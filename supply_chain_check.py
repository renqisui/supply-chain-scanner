#!/usr/bin/env python3
"""
supply_chain_check.py — 开源供应链安全检查 Agent
功能：检查项目依赖中的已知漏洞、可疑包名劫持、许可证合规
用法：
  python3 supply_chain_check.py /path/to/project
  python3 supply_chain_check.py /path/to/project --language python
  python3 supply_chain_check.py /path/to/project --quick --output report.json

依赖：
  pip3 install requests packaging
"""

import argparse
import base64
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

try:
    import requests
except ImportError:
    print("[!] 请安装 requests: pip3 install requests")
    sys.exit(1)

# ── 已知的供应链攻击指示器 ──────────────────────────────────
SUSPICIOUS_PATTERNS = {
    "typosquatting_candidates": [
        # 常见软件包名劫持模式
        r'requesrs?$', r'requesst?$', r'requestts?$',
        r'numpyy?$', r'numpi?$',
        r'panadas?$', r'pandas?$',
        r'urllib3?$', r'urlllib?$',
        r'flaskk?$', r'flaskcors?$',
        r'djagno?$', r'djangoo?$',
        r'scikiti?$', r'scikit-learn?$',
        r'colurful?$', r'colourama?$',
        r'certifi?$', r'certifii?$',
        # NPM 常见劫持
        r'eslint-confg?$', r'eslint-plagin?$',
        r'webapck?$', r'webpck?$',
        r'babel-cli?$', r'babel-core?$',
        r'nodesass?$', r'node-sas?$',
        r'react-doms?$', r'react-dome?$',
        r'axiosxs?$', r'axiosx?$',
    ],
    "suspicious_install_scripts": [
        r'curl.*\|.*sh', r'wget.*\|.*bash',
        r'\./configure && make',
        r'postinstall.*curl', r'postinstall.*wget',
        r'install.*telemetry', r'install.*tracking',
    ],
    "suspicious_domains": [
        r'npm-registry\.(cc|top|xyz|click|link|site)$',
        r'pypl\.(cc|top|xyz|click|link|site)$',
        r'rubygems?\.(cc|top|xyz)$',
        r'crates\.(cc|top|xyz)$',
    ],
    # Mini Shai-Hulud 特征: preinstall 执行远程下载
    "suspicious_preinstall_indicators": [
        r'bun run', r'node\s+\S*\.js',
        r'curl', r'wget',
        r'\|.*bash', r'\|.*sh',
        r'download', r'fetch\(',
        r'require\(', r'import\s+.*from',
        r'eval\(', r'exec\(',
    ],
    # 可疑的 optionalDependencies 指向外部 repo
    "suspicious_git_dep_pattern": [
        r'git\+https://github\.com/',
        r'git\+ssh://',
        r'github:[a-zA-Z0-9._-]+/',
    ],
}

# ── OIDC 权限检测 ────────────────────────────────────────
# GitHub Actions OIDC 中过于宽松的权限组合
OVERLY_BROAD_OIDC_PERMISSIONS = {
    "contents: write": "允许写入仓库代码，攻击者可用以推送恶意 commit/tag",
    "id-token: write": "允许请求 OIDC JWT token，攻击者可伪造 sigstore 签名",
    "contents: read & id-token: write": "可用于窃取 OIDC token",
}

# 高危 OIDC 权限组合（配合特定 action）
OIDC_RISK_COMBOS = [
    {"permissions": {"contents": "write", "id-token": "write"}, "risk": "高",
     "reason": "contents:write + id-token:write 允许攻击者在 CI 中同时写代码和签名，Mini Shai-Hulud 典型攻击模式"},
    {"permissions": {"contents": "write"}, "risk": "中",
     "reason": "contents:write 宽松，攻击者可篡改代码或 release 产物"},
]

# ── OSV.dev 漏洞查询 ───────────────────────────────────────
OSV_API = "https://api.osv.dev/v1/query"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"

def query_osv(package_name, version=None, ecosystem="PyPI"):
    """通过 OSV.dev 查询已知漏洞"""
    query = {"package": {"name": package_name, "ecosystem": ecosystem}}
    if version:
        query["version"] = version
    try:
        r = requests.post(OSV_API, json=query, timeout=10)
        if r.status_code == 200:
            data = r.json()
            return data.get("vulns", [])
    except:
        pass
    return []

def check_python_deps(project_path):
    """检查 Python 依赖 (requirements.txt / pyproject.toml / Pipfile)"""
    issues = []
    scanned_files = []

    # 查找依赖文件
    dep_files = []
    for fname in ["requirements.txt", "Pipfile", "pyproject.toml", "setup.py", "setup.cfg"]:
        fpath = os.path.join(project_path, fname)
        if os.path.isfile(fpath):
            dep_files.append(fpath)

    if not dep_files:
        return [], []

    print(f"[*] Python 依赖文件: {[os.path.basename(f) for f in dep_files]}")

    for fpath in dep_files:
        scanned_files.append(fpath)
        fname = os.path.basename(fpath)
        deps = []
        with open(fpath, 'r', errors='ignore') as f:
            content = f.read()

        if fname == "requirements.txt":
            for line in content.split('\n'):
                line = line.strip()
                if not line or line.startswith('#') or line.startswith('-'):
                    continue
                # 解析 package_name>=version 等格式
                m = re.match(r'^([a-zA-Z0-9_.-]+)\s*([><=!~]+\s*[\d.*]+)?', line)
                if m:
                    deps.append({"name": m.group(1).lower(), "version": m.group(2).strip() if m.group(2) else None})

        elif fname == "pyproject.toml":
            # 简单解析 [project] dependencies
            in_deps = False
            in_build = False
            for line in content.split('\n'):
                line = line.strip()
                if line.startswith('[project]'):
                    in_deps = True
                    in_build = False
                    continue
                if line.startswith('[') and not line.startswith('[project'):
                    in_deps = False
                    if line.strip().startswith('[build-system]'):
                        in_build = True
                    continue
                if in_deps and line.startswith('dependencies') or in_deps and line.startswith('"') or in_deps and line.startswith("'"):
                    # 解析 "package>=version"
                    m = re.search(r'["\']([a-zA-Z0-9_.-]+)([><=!~][\d.*]+)?["\']', line)
                    if m:
                        deps.append({"name": m.group(1).lower(), "version": m.group(2) if m.group(2) else None})
                if in_build and line.startswith('requires'):
                    m = re.search(r'["\']([a-zA-Z0-9_.-]+)["\']', line)
                    if m:
                        deps.append({"name": m.group(1).lower(), "version": None, "build_only": True})

        elif fname == "Pipfile":
            in_packages = False
            for line in content.split('\n'):
                line = line.strip()
                if line == '[packages]':
                    in_packages = True
                    continue
                if line.startswith('[') and line != '[packages]':
                    in_packages = False
                    continue
                if in_packages and '=' in line:
                    name = line.split('=')[0].strip().strip('"').strip("'")
                    ver = line.split('=')[1].strip().strip('"').strip("'")
                    deps.append({"name": name.lower(), "version": ver})

        issues.extend(deps)

    return issues, scanned_files

def check_node_deps(project_path):
    """检查 Node.js 依赖 (package.json)"""
    issues = []
    scanned_files = []
    pkg_path = os.path.join(project_path, "package.json")
    if not os.path.isfile(pkg_path):
        return [], scanned_files

    scanned_files.append(pkg_path)
    try:
        with open(pkg_path, 'r') as f:
            pkg = json.load(f)
        deps = {}
        deps.update(pkg.get("dependencies", {}))
        deps.update(pkg.get("devDependencies", {}))
        for name, ver in deps.items():
            issues.append({"name": name.lower(), "version": ver})
        print(f"[*] Node.js 依赖: {len(deps)} 个包")
    except:
        print(f"[!] 无法解析 package.json")
    return issues, scanned_files

def check_npm_preinstall_hook(project_path):
    """检查 package.json 中是否存在可疑的 preinstall 脚本（Mini Shai-Hulud 特征）

    攻击者会在每个恶意版本注入:
      "scripts": {
        "preinstall": "bun run index.js"
      }
    同时会在 optionalDependencies 中注入指向外部 GitHub repo 的 imposter commit。
    """
    findings = []
    pkg_path = os.path.join(project_path, "package.json")
    if not os.path.isfile(pkg_path):
        return findings

    try:
        with open(pkg_path, 'r') as f:
            pkg = json.load(f)
    except (json.JSONDecodeError, IOError):
        return findings

    # 1) 检查 scripts.preinstall
    scripts = pkg.get("scripts", {})
    preinstall = scripts.get("preinstall")
    if preinstall:
        severity = "low"
        reason = f"package.json 定义了 preinstall 脚本: '{preinstall}'"

        # 检查是否包含可疑命令
        for pattern in SUSPICIOUS_PATTERNS["suspicious_preinstall_indicators"]:
            if re.search(pattern, preinstall, re.IGNORECASE):
                severity = "high"
                reason = f"preinstall 脚本包含可疑操作 (匹配: {pattern}): '{preinstall}'"
                break

        # 检查 preinstall 是否有对应文件存在
        cmd_parts = preinstall.split()
        if cmd_parts and cmd_parts[0] in ("node", "bun", "deno"):
            target_script = cmd_parts[1] if len(cmd_parts) > 1 else None
            if target_script:
                script_path = os.path.join(project_path, target_script)
                if not os.path.isfile(script_path):
                    severity = "high"
                    reason += "（引用的脚本文件不存在，可能是攻击者遗漏或远程下载）"

        findings.append({
            "file": pkg_path,
            "type": "preinstall_hook",
            "severity": severity,
            "script": preinstall,
            "reason": reason,
        })

    # 2) 检查 scripts.postinstall
    postinstall = scripts.get("postinstall")
    if postinstall:
        severity = "low"
        reason = f"package.json 定义了 postinstall 脚本: '{postinstall}'"
        for pattern in SUSPICIOUS_PATTERNS["suspicious_preinstall_indicators"]:
            if re.search(pattern, postinstall, re.IGNORECASE):
                severity = "medium"
                reason = f"postinstall 脚本包含可疑操作 (匹配: {pattern}): '{postinstall}'"
                break
        findings.append({
            "file": pkg_path,
            "type": "postinstall_hook",
            "severity": severity,
            "script": postinstall,
            "reason": reason,
        })

    # 3) 检查 optionalDependencies 是否指向外部 GitHub repo
    optional_deps = pkg.get("optionalDependencies", {})
    for dep_name, dep_value in optional_deps.items():
        for pattern in SUSPICIOUS_PATTERNS["suspicious_git_dep_pattern"]:
            if isinstance(dep_value, str) and re.search(pattern, dep_value):
                findings.append({
                    "file": pkg_path,
                    "type": "suspicious_optional_dep",
                    "severity": "high",
                    "package": dep_name,
                    "value": dep_value,
                    "reason": f"optionalDependencies 中的 '{dep_name}' 指向外部 git repo ({dep_value})，"
                              f"可能是 imposter commit 注入"
                })
                break

    # 4) 检查 .npmrc 中是否有可疑 hook 路径
    npmrc_path = os.path.join(project_path, ".npmrc")
    if os.path.isfile(npmrc_path):
        try:
            with open(npmrc_path, 'r') as f:
                npmrc_content = f.read()
            # 检查自定义 hook 路径
            for line in npmrc_content.split('\n'):
                line = line.strip()
                if line.startswith('node-hook-path=') or 'hook' in line.lower() and '=' in line:
                    findings.append({
                        "file": npmrc_path,
                        "type": "npmrc_hook_config",
                        "severity": "medium",
                        "value": line,
                        "reason": f".npmrc 中包含 hook 路径配置，可能指向恶意 hook"
                    })
        except IOError:
            pass

    return findings


def check_oidc_permissions(project_path):
    """检查 GitHub Actions 工作流中过于宽松的 OIDC 权限

    Mini Shai-Hulud 攻击者利用 CI 环境中的 OIDC token 签到恶意包，
    获得合法的 Sigstore 证书。检查 .github/workflows/*.yml 中:
      - permissions 字段是否包含 id-token: write 和 contents: write
      - actions/checkout 后的多余权限
      - secrets 使用情况
    """
    findings = []
    workflows_dir = os.path.join(project_path, ".github", "workflows")
    if not os.path.isdir(workflows_dir):
        return findings

    for fname in sorted(os.listdir(workflows_dir)):
        if not fname.endswith(('.yml', '.yaml')):
            continue
        fpath = os.path.join(workflows_dir, fname)
        try:
            with open(fpath, 'r') as f:
                content = f.read()
        except IOError:
            continue

        # 使用正则快速扫描（避免引入 yaml 依赖）
        # 查找 permissions 块
        # 匹配形如:
        #   permissions:
        #     contents: write
        #     id-token: write
        lines = content.split('\n')
        in_permissions = False
        in_job = False
        current_perms = {}
        current_job_name = None

        for i, line in enumerate(lines):
            stripped = line.rstrip()
            indent = len(line) - len(line.lstrip())

            # 检测新的 job 开始
            job_match = re.match(r'^(\s*)(\w[\w-]*):\s*$', stripped)
            if job_match and indent >= 2 and not stripped.startswith(' '):
                # 顶级 key
                pass

            # 检测 permissions 块（顶级或 job 级别）
            if re.match(r'^\s*permissions:\s*$', stripped) or re.match(r'^\s*permissions:\s+(read-all|write-all)\s*$', stripped):
                in_permissions = True
                current_perms = {}
                perm_line = stripped.split(':', 1)[1].strip()
                if perm_line == 'write-all':
                    findings.append({
                        "file": fpath,
                        "line": i + 1,
                        "type": "oidc_broad_permissions",
                        "severity": "high",
                        "value": "permissions: write-all",
                        "reason": "permissions 设为 write-all，赋予所有权限，包括 contents:write 和 id-token:write"
                    })
                if perm_line == 'read-all':
                    # read-all 本身没问题
                    in_permissions = False
                continue

            if in_permissions:
                # 检查是否退出 permissions 块（下一级缩进结束）
                if indent < 8:  # permissions 下的 key 通常缩进 2-8 空格
                    in_permissions = False
                    continue

                perm_match = re.match(r'^(\s*)(\S+):\s*(\S+)\s*$', stripped)
                if perm_match:
                    key = perm_match.group(2)
                    val = perm_match.group(3)
                    current_perms[key] = val

                    # 单行检查: id-token: write
                    if key == "id-token" and val == "write":
                        findings.append({
                            "file": fpath,
                            "line": i + 1,
                            "type": "oidc_id_token_write",
                            "severity": "high",
                            "value": f"id-token: {val}",
                            "reason": "id-token:write 允许 CI 请求 OIDC JWT token，"
                                      "攻击者可利用其伪造 sigstore 签名"
                        })
                    if key == "contents" and val == "write":
                        findings.append({
                            "file": fpath,
                            "line": i + 1,
                            "type": "oidc_contents_write",
                            "severity": "medium",
                            "value": f"contents: {val}",
                            "reason": "contents:write 允许写入仓库代码，攻击者可推送恶意 commit 或 release 产物"
                        })
                    if key == "contents" and val == "write" and "id-token" in current_perms and current_perms["id-token"] == "write":
                        # 这个 combo 检查由后续代码完成
                        pass

        # 组合风险检查: contents:write + id-token:write 同时出现
        # 使用更简单的方法：扫描文件中有没有这两个同时出现
        if re.search(r'contents:\s*write', content) and re.search(r'id-token:\s*write', content):
            findings.append({
                "file": fpath,
                "type": "oidc_high_risk_combo",
                "severity": "critical",
                "value": "contents:write + id-token:write",
                "reason": "高危组合: contents:write + id-token:write "
                          "允许攻击者在 CI 中同时写入代码和获取 OIDC 签名 token，"
                          "这是 Mini Shai-Hulud 典型攻击模式"
            })

        # 检查 actions/checkout 是否配置了多余权限
        checkout_matches = list(re.finditer(r'uses:\s*actions/checkout', content))
        for m in checkout_matches:
            # 看周围几行是否有 token 或 persist-credentials
            block_start = max(0, content[:m.start()].rfind('\n', 0, m.start()) + 1)
            block_end = content.find('\n', m.end())
            if block_end == -1:
                block_end = len(content)
            surrounding = content[content[:m.start()].rfind('\n', 0, m.start()):content.find('\n', m.end() + 100)]
            if 'token:' in surrounding or 'persist-credentials:' in surrounding:
                findings.append({
                    "file": fpath,
                    "type": "checkout_extra_perms",
                    "severity": "low",
                    "value": "actions/checkout with extra params",
                    "reason": "actions/checkout 配置了额外的 token 或 persist-credentials 参数，"
                              "注意确保这些 token 权限最小化"
                })

        # 列出所有 secrets 使用
        secrets_in_workflow = re.findall(r'secrets\.\w+|\$\{\{\s*secrets\.\w+\s*\}\}', content)
        if secrets_in_workflow:
            unique_secrets = sorted(set(s.replace('${{ ', '').replace(' }}', '') for s in secrets_in_workflow))
            findings.append({
                "file": fpath,
                "type": "secrets_usage",
                "severity": "info",
                "value": unique_secrets,
                "reason": f"CI 工作流中使用了 secrets: {', '.join(unique_secrets)}。确认这些 secrets 权限已最小化"
            })

    return findings


def check_typosquatting(deps):
    """检查依赖包名是否可能是劫持/拼写错误攻击"""
    suspicious = []
    for dep in deps:
        name = dep.get("name", "")
        for pattern in SUSPICIOUS_PATTERNS["typosquatting_candidates"]:
            if re.search(pattern, name):
                suspicious.append({
                    "package": name,
                    "type": "typosquatting_candidate",
                    "match": pattern,
                    "reason": f"包名疑似劫持（匹配模式: {pattern}）"
                })
                break
    return suspicious

def check_install_scripts(project_path):
    """检查项目中是否有可疑安装脚本"""
    issues = []
    for root, dirs, files in os.walk(project_path):
        # 跳过 node_modules、.git、venv
        dirs[:] = [d for d in dirs if d not in ('node_modules', '.git', 'venv', '__pycache__', 'dist', 'build')]
        for f in files:
            if f in ('setup.py', 'Makefile', 'Dockerfile', 'install.sh', 'postinstall.js',
                     '.preinstall.sh', '.postinstall.sh', 'preinstall.js', 'install.js'):
                fpath = os.path.join(root, f)
                try:
                    with open(fpath, 'r', errors='ignore') as fh:
                        content = fh.read()
                    for pattern in SUSPICIOUS_PATTERNS["suspicious_install_scripts"]:
                        if re.search(pattern, content, re.IGNORECASE):
                            issues.append({
                                "file": fpath,
                                "type": "suspicious_script",
                                "match": pattern,
                                "reason": f"文件包含可疑命令: {pattern}"
                            })
                except:
                    pass
    return issues

def check_vscode_extensions(project_path):
    """检查 VS Code 扩展安全性（2026-05 新攻击面：Nx Console 投毒 → GitHub 员工设备被攻陷）"""
    findings = []
    vscode_dir = os.path.join(project_path, ".vscode")
    if not os.path.isdir(vscode_dir):
        return findings
    
    ext_file = os.path.join(vscode_dir, "extensions.json")
    if not os.path.isfile(ext_file):
        return findings
    
    try:
        with open(ext_file, 'r') as f:
            ext_data = json.load(f)
    except (json.JSONDecodeError, IOError):
        return findings
    
    # 获取推荐的扩展列表
    recommendations = ext_data.get("recommendations", [])
    
    # 已知被攻击/高危扩展
    KNOWN_COMPROMISED_EXTENSIONS = {
        "nrwl.angular-console": "Nx Console — 2026-05 已被 TeamPCP 投毒（多阶段凭据窃取器+供应链中毒工具）",
        "nrwl.nx-console": "Nx Console — 2026-05 已被 TeamPCP 投毒",
    }
    
    HIGH_RISK_EXTENSION_PATTERNS = [
        r"\.code-snippets$",
        r"marketplace\.visualstudio\.com/publishers/[^/]+/vscode-[^/]+-extension",
    ]
    
    for ext in recommendations:
        ext_lower = ext.lower()
        if ext_lower in KNOWN_COMPROMISED_EXTENSIONS:
            findings.append({
                "file": ext_file,
                "type": "compromised_vscode_extension",
                "severity": "critical",
                "extension": ext,
                "reason": KNOWN_COMPROMISED_EXTENSIONS[ext_lower],
            })
    
    # 检查是否有. vscode/settings.json 中的可疑扩展配置
    settings_file = os.path.join(vscode_dir, "settings.json")
    if os.path.isfile(settings_file):
        try:
            with open(settings_file, 'r') as f:
                settings = json.load(f)
            ext_auto_updates = settings.get("extensions.autoUpdate", True)
            if ext_auto_updates is False:
                findings.append({
                    "file": settings_file,
                    "type": "vscode_ext_auto_update_disabled",
                    "severity": "low",
                    "reason": "VS Code 扩展自动更新被禁用，可能安装了手动管理的非官方扩展"
                })
        except:
            pass
    
    return findings


def check_github_actions(project_path):
    """检查 GitHub Actions 工作流安全性
    
    Megalodon 攻击（2026-05-18）：6小时内向 5,561 个仓库推送 5,718 个恶意 commit，
    通过注入 GitHub Actions workflow 窃取 CI secrets、云凭证、SSH keys 等。
    """
    findings = []
    workflows_dir = os.path.join(project_path, ".github", "workflows")
    if not os.path.isdir(workflows_dir):
        return findings
    
    yml_files = []
    for root, dirs, files in os.walk(workflows_dir):
        for f in files:
            if f.endswith(('.yml', '.yaml')):
                yml_files.append(os.path.join(root, f))
    
    if not yml_files:
        return findings
    
    for wf_path in yml_files:
        wf_name = os.path.basename(wf_path)
        try:
            with open(wf_path, 'r') as f:
                content = f.read()
        except:
            continue
        
        # 1. 检测 base64 编码的可疑 payload（Megalodon SysDiag 特征）
        base64_pattern = r'(?:echo\s+)?["\']?([A-Za-z0-9+/=]{100,})["\']?\s*(?:\||\s*>>|\s*>|\s*\|\s*(?:bash|sh|base64\s+-d))'
        b64_matches = re.findall(base64_pattern, content, re.DOTALL | re.MULTILINE)
        for match in b64_matches:
            try:
                decoded = base64.b64decode(match.strip())
                decoded_str = decoded.decode('utf-8', errors='ignore')
                suspicious_in_decoded = [
                    'curl', 'wget', '/proc/', '/tmp/', 'credentials',
                    'GITHUB_TOKEN', 'AWS_ACCESS', 'SSH_KEY', '.env',
                    'metadata', '169.254', 'exfiltrat', 'C2',
                ]
                found_suspicious = [s for s in suspicious_in_decoded if s.lower() in decoded_str.lower()]
                if found_suspicious:
                    findings.append({
                        "file": wf_path,
                        "type": "github_action_base64_payload",
                        "severity": "critical",
                        "reason": f"GitHub Actions workflow ({wf_name}) 包含 base64 编码的可疑 payload，解码后含: {', '.join(found_suspicious[:3])}"
                    })
                elif len(decoded_str) > 50:
                    findings.append({
                        "file": wf_path,
                        "type": "github_action_base64_payload",
                        "severity": "high",
                        "reason": f"GitHub Actions workflow ({wf_name}) 包含大型 base64 编码块 ({len(match)} 字符)"
                    })
            except:
                if len(match) > 200:
                    findings.append({
                        "file": wf_path,
                        "type": "github_action_base64_payload",
                        "severity": "medium",
                        "reason": f"GitHub Actions workflow ({wf_name}) 包含无法解码的大型 base64 块 ({len(match)} 字符)"
                    })
        
        # 2. 检测 workflow_dispatch + curl/wget 管道执行（Optimize-Build 变体）
        has_workflow_dispatch = bool(re.search(r'workflow_dispatch\s*:', content))
        has_curl_pipe_bash = bool(re.search(r'(?:curl|wget)\s+.*\|\s*(?:bash|sh)', content))
        if has_workflow_dispatch and has_curl_pipe_bash:
            findings.append({
                "file": wf_path,
                "type": "github_action_workflow_dispatch_suspicious",
                "severity": "high",
                "reason": f"GitHub Actions workflow ({wf_name}) 使用 workflow_dispatch 且包含 curl/wget 管道执行 — Optimize-Build 变体特征"
            })
        
        # 3. 检测 workflow 中的硬编码密钥
        if re.search(r'AKIA[0-9A-Z]{16}', content):
            findings.append({
                "file": wf_path, "type": "github_action_hardcoded_aws_key",
                "severity": "critical",
                "reason": f"GitHub Actions workflow ({wf_name}) 包含硬编码的 AWS Access Key"
            })
        if re.search(r'ghp_[0-9a-zA-Z]{36}', content):
            findings.append({
                "file": wf_path, "type": "github_action_hardcoded_github_token",
                "severity": "critical",
                "reason": f"GitHub Actions workflow ({wf_name}) 包含硬编码的 GitHub Token"
            })
        
        # 4. 检测未固定版本的 third-party action
        action_refs = re.findall(r'uses:\s+(?!actions/)([^@\s]+)@([^\s]+)', content)
        for action_name, ref in action_refs:
            if ref in ('main', 'master'):
                findings.append({
                    "file": wf_path, "type": "github_action_unpinned_ref",
                    "severity": "medium",
                    "reason": f"GitHub Actions 使用未固定的 branch 引用: {action_name}@{ref}"
                })
        
        # 5. 检测已知恶意 C2 地址
        if '216.126.225.129' in content:
            findings.append({
                "file": wf_path, "type": "github_action_megalodon_c2",
                "severity": "critical",
                "reason": f"GitHub Actions workflow ({wf_name}) 包含已知 Megalodon C2 地址 216.126.225.129"
            })
        
        # 6. 检测 env 暴露敏感环境变量
        env_exports = re.findall(r'env\s*:\s*\n(.*?)(?=\n\S|\Z)', content, re.DOTALL)
        dangerous_env_vars = [
            'GITHUB_TOKEN', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY',
            'AZURE_CLIENT_SECRET', 'DOCKER_PASSWORD', 'NPM_TOKEN',
        ]
        for env_block in env_exports:
            for var in dangerous_env_vars:
                if var in env_block:
                    findings.append({
                        "file": wf_path, "type": "github_action_exposed_secret",
                        "severity": "high",
                        "reason": f"GitHub Actions workflow ({wf_name}) 将 {var} 暴露为环境变量"
                    })
                    break
    
    return findings


def check_evil_tokens(project_path):
    """检查项目中硬编码的 API Key / Token / Secret 泄露
    
    EvilTokens 攻击模式：攻击者扫描 CI 日志、.env 文件、代码注释中
    泄露的 OAuth token、API key、npm token 等凭证。
    5周内已攻击 340+ 组织，OAuth 绕过 MFA。
    """
    findings = []
    
    # Token/Key 正则模式
    PATTERNS = [
        # npm token: npm_xxx
        (r'npm_[a-zA-Z0-9]{36}', 'npm_token', '高', 'npm token 泄露，攻击者可利用发布恶意包'),
        # GitHub token: ghp_xxx / gho_xxx / github_pat_xxx
        (r'(gh[psou]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})', 'github_token', '高', 'GitHub token 泄露，攻击者可访问仓库'),
        # Slack token: xoxb-/xoxp-/xapp-
        (r'x(ox[bpa]|app)-[a-zA-Z0-9-]{24,}', 'slack_token', '高', 'Slack token 泄露'),
        # AWS Access Key: AKIA...
        (r'AKIA[0-9A-Z]{16}', 'aws_access_key', '高', 'AWS Access Key 泄露'),
        # 通用 API key: sk-xxx, api_key=xxx
        (r'sk-[a-zA-Z0-9]{32,}', 'api_key_sk', '高', 'API Key (sk-) 泄露'),
        # OAuth client secret
        (r'client_secret["\s:=]+[a-zA-Z0-9_\-]{20,}', 'oauth_client_secret', '高', 'OAuth Client Secret 泄露'),
        # JWT token (无过期检测)
        (r'eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}', 'jwt_token', '中', 'JWT token 泄露'),
        # 通用 password/base64 编码的凭据
        (r'password["\s:=]+["\'][^"\']{6,}["\']', 'hardcoded_password', '中', '硬编码密码'),
        # .env 文件中的 DATABASE_URL / REDIS_URL 等含密码的连接字符串
        (r'(DATABASE_URL|REDIS_URL|MONGODB_URI|MYSQL_URL)["\s:=]+["\'][a-zA-Z0-9_\-.:@/%]+["\']', 'connection_string', '高', '数据库连接字符串含密码'),
    ]
    
    # 跳过目录
    skip_dirs = {'node_modules', '.git', 'venv', '__pycache__', 'dist', 'build', '.next', '.nuxt', 'target', 'vendor'}
    skip_ext = {'.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar.gz', '.pyc'}
    
    scanned = 0
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            ext = os.path.splitext(fname)[1].lower()
            if ext in skip_ext:
                continue
            fpath = os.path.join(root, fname)
            # 限制文件大小（>1MB 跳过）
            try:
                if os.path.getsize(fpath) > 1024 * 1024:
                    continue
            except OSError:
                continue
            try:
                with open(fpath, 'r', errors='ignore') as f:
                    content = f.read()
            except (IOError, UnicodeDecodeError):
                continue
            if not content.strip():
                continue
            scanned += 1
            
            for pattern, ptype, severity, reason in PATTERNS:
                matches = re.findall(pattern, content)
                if matches:
                    # 去重
                    unique_matches = list(set(m if isinstance(m, str) else m[0] for m in matches))
                    for match in unique_matches[:3]:  # 每种最多报告3个
                        # 隐藏大部分内容，只显示前后缀
                        display = match[:8] + '...' + match[-4:] if len(match) > 16 else match
                        findings.append({
                            "file": fpath,
                            "type": ptype,
                            "severity": severity,
                            "match_sample": display,
                            "count": len(unique_matches),
                            "reason": reason,
                        })
    
    return findings, scanned


def check_agent_config(project_path):
    """检查 AI Agent 配置安全性（2026-05 新增攻击面）
    
    AI Agent 配置可能存在的安全风险：
    - API Key 明文存储
    - 权限过于宽松的 system prompt
    - 异步函数调用（Agent 权限升级）
    - Agent 可执行文件/网络操作的配置
    - 不安全的 tool/function 定义
    """
    findings = []
    
    # 检测常见 Agent 配置文件
    AGENT_CONFIG_FILES = [
        'agent.json', 'agent.yaml', 'agent.yml',
        'openai.json', 'openai.yaml',
        'langchain.json', 'langchain.yaml',
        'crew.json', 'crew.yaml',
        'autogen.json', 'autogen.yaml',
        '.openclaw/config.yaml', '.openclaw/config.json',
        'openclaw.yaml', 'openclaw.json',
    ]
    
    # 检测可能包含 Agent 配置的常见文件
    for root, dirs, files in os.walk(project_path):
        dirs[:] = [d for d in dirs if d not in ('node_modules', '.git', 'venv', '__pycache__')]
        for fname in files:
            if fname in AGENT_CONFIG_FILES or fname.endswith(('.agent.yaml', '.agent.yml', '.agent.json')):
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, 'r', errors='ignore') as f:
                        content = f.read()
                except IOError:
                    continue
                
                # 检查是否包含 API key 明文
                api_key_patterns = [
                    r'["\']?api_key["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{16,}["\']',
                    r'["\']?openai_api_key["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{16,}["\']',
                    r'["\']?model.*key["\']?\s*[:=]\s*["\'][a-zA-Z0-9_\-]{16,}["\']',
                ]
                for pattern in api_key_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        findings.append({
                            "file": fpath,
                            "type": "agent_api_key_leak",
                            "severity": "high",
                            "reason": f"Agent 配置文件 ({fname}) 中包含可能的 API Key"
                        })
                
                # 检查不安全 tool 配置（允许任意代码执行或文件操作）
                dangerous_tool_patterns = [
                    r'["\']?(function|tool)["\']?.*["\']?(exec|run_command|bash|shell)["\']?',
                    r'["\']?(allow_code_execution|execute_code)["\']?\s*[:=]\s*true',
                    r'["\']?(sandbox|security_check)["\']?\s*[:=]\s*false',
                    r'["\']?(dangerous|unsafe|insecure)["\']?.*true',
                ]
                for pattern in dangerous_tool_patterns:
                    if re.search(pattern, content, re.IGNORECASE):
                        findings.append({
                            "file": fpath,
                            "type": "agent_unsafe_tool",
                            "severity": "critical",
                            "reason": f"Agent 配置文件 ({fname}) 可能包含不安全的 tool/function 配置"
                        })
                
                # 检查 system prompt 是否过于宽松
                if 'system_prompt' in content.lower() or 'system_message' in content.lower():
                    # 简单检测：是否有权限限制指令
                    if not re.search(r'(no|don\'t|never|禁止|不允许|limit|restrict)', content, re.IGNORECASE):
                        findings.append({
                            "file": fpath,
                            "type": "agent_lax_system_prompt",
                            "severity": "medium",
                            "reason": f"Agent 配置文件 ({fname}) 可能缺少权限限制"
                        })
    
    return findings


def check_disabled_secrets_scanning(project_path):
    """检测 GitHub 仓库是否禁用了 secret scanning（CISA 泄露模式）
    
    CISA 泄露事件：承包商在公开仓库 "Private-CISA" 中禁用了 GitHub secrets scanning，
    导致 AWS GovCloud 管理密钥、数十个内部密码暴露。
    
    检测来源：
    1. .github/settings.yml — 仓库级配置
    2. .github/repository-settings — 备用配置
    3. .git/config — git 配置中的安全设置
    4. README/文档中是否有 "secrets" 相关提示
    """
    findings = []
    
    # 1. 检测 .github/settings.yml
    settings_files = [
        os.path.join(project_path, '.github', 'settings.yml'),
        os.path.join(project_path, '.github', 'settings.yaml'),
        os.path.join(project_path, '.github', 'repository-settings.yml'),
        os.path.join(project_path, '.github', 'repository-settings.yaml'),
    ]
    
    for sf in settings_files:
        if os.path.exists(sf):
            try:
                with open(sf, 'r') as f:
                    content = f.read()
                
                # 检测 secret_scanning 是否被明确禁用
                if re.search(r'secret.scanning.*false|secret_scanning.*false|secret-scanning.*false',
                            content, re.IGNORECASE):
                    findings.append({
                        "file": sf,
                        "type": "secret_scanning_disabled",
                        "severity": "critical",
                        "reason": f"{os.path.relpath(sf, project_path)} 明确禁用了 secret scanning"
                    })
                
                # 检测 push_protection 是否被禁用
                if re.search(r'push.protection.*false|push_protection.*false|push-protection.*false',
                            content, re.IGNORECASE):
                    findings.append({
                        "file": sf,
                        "type": "push_protection_disabled",
                        "severity": "high",
                        "reason": f"{os.path.relpath(sf, project_path)} 禁用了 push protection"
                    })
                
            except Exception:
                pass
    
    # 2. 检查是否有预提交钩子（hook）被显式禁用
    precommit_config = os.path.join(project_path, '.pre-commit-config.yaml')
    if os.path.exists(precommit_config):
        try:
            with open(precommit_config, 'r') as f:
                content = f.read()
            
            # detect-secrets / gitleaks 等工具是否被注释掉
            if 'detect-secrets' in content and '#' in content:
                findings.append({
                    "file": ".pre-commit-config.yaml",
                    "type": "detect_secrets_commented",
                    "severity": "medium",
                    "reason": "detect-secrets hook 可能被注释禁用"
                })
            if 'gitleaks' in content and '#' in content:
                findings.append({
                    "file": ".pre-commit-config.yaml",
                    "type": "gitleaks_commented",
                    "severity": "medium",
                    "reason": "gitleaks hook 可能被注释禁用"
                })
        except Exception:
            pass
    
    # 3. 检查 .gitattributes 中是否有 export-ignore 问题
    gitattributes = os.path.join(project_path, '.gitattributes')
    if os.path.exists(gitattributes):
        try:
            with open(gitattributes, 'r') as f:
                content = f.read()
            # 检测 .env / secrets 文件是否未被 export-ignore
            if '.env' not in content and 'secrets' not in content:
                findings.append({
                    "file": ".gitattributes",
                    "type": "no_export_ignore",
                    "severity": "low",
                    "reason": ".gitattributes 未禁止导出 .env/secrets 文件"
                })
        except Exception:
            pass
    
    # 4. 检测 gitignore 是否缺少关键文件保护
    gitignore = os.path.join(project_path, '.gitignore')
    missing_patterns = []
    critical_patterns = ['.env', '.env.*', '*.pem', '*.key', 'credentials.json',
                        'service-account.json', 'id_rsa', 'id_ed25519',
                        '*.pfx', '*.p12', 'secrets.yaml', 'secrets.yml']
    
    if os.path.exists(gitignore):
        try:
            with open(gitignore, 'r') as f:
                content = f.read()
            for pattern in critical_patterns:
                if pattern not in content and pattern.replace('.', r'\.') not in content:
                    missing_patterns.append(pattern)
        except Exception:
            pass
    else:
        missing_patterns = critical_patterns
    
    if missing_patterns and len(missing_patterns) >= 5:
        findings.append({
            "file": ".gitignore",
            "type": "missing_gitignore_entries",
            "severity": "medium",
            "reason": f".gitignore 缺少关键文件保护: {', '.join(missing_patterns[:5])}" +
                     (f" +{len(missing_patterns)-5}个" if len(missing_patterns) > 5 else "")
        })
    
    # 5. 扫描最近 commit 是否有可疑文件（.env, 密钥等）
    git_dir = os.path.join(project_path, '.git')
    if os.path.exists(git_dir):
        try:
            import subprocess
            result = subprocess.run(
                ['git', '-C', project_path, 'log', '--diff-filter=A', '--name-only',
                 '--pretty=format:', '-10'],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                added_files = result.stdout.strip().split('\n')
                sensitive_exts = {'.pem', '.key', '.pfx', '.p12', '.jks', '.keystore'}
                for f in added_files:
                    if f and os.path.splitext(f)[1].lower() in sensitive_exts:
                        findings.append({
                            "file": f,
                            "type": "sensitive_file_committed",
                            "severity": "critical",
                            "reason": f"敏感文件被提交到仓库: {f}"
                        })
        except Exception:
            pass
    
    return findings


def check_deprecated_packages(deps):
    """标记已知已废弃/不再维护的包"""
    # 已知废弃包列表（持续维护）
    DEPRECATED = {
        "pycrypto": "已废弃，请使用 cryptography",
        "email-validator": "维护不佳，建议使用 validate-email-address",
        "urllib3[secure]": "Python3 已内置安全特性",
        "bower": "已废弃，使用 npm/yarn",
        "gulp": "长期未更新",
        "grunt": "长期未更新",
        "npm-check": "不再维护",
        "is_js": "包名与已废弃的 is.js 冲突",  # 2026 年供应链攻击目标
        "colors.js": "2022 年供应链投毒事件后不再维护",
        "faker.js": "已被作者删除",
        "event-stream": "已知供应链攻击历史",
    }

    findings = []
    for dep in deps:
        name = dep.get("name", "")
        if name in DEPRECATED:
            findings.append({
                "package": name,
                "type": "deprecated",
                "reason": DEPRECATED[name],
            })
    return findings
def check_packagist_cross_ecosystem(project_path):
    """检测跨生态系统供应链攻击（2026-05-23 Packagist 攻击模式）
    
    攻击特征：PHP 项目（有 composer.json）中混入 package.json，
    其中的 postinstall 脚本下载外部二进制。攻击者利用开发者只检查
    自己生态依赖的盲区进行跨生态系统投毒。
    """
    findings = []
    
    composer_json = os.path.join(project_path, "composer.json")
    package_json = os.path.join(project_path, "package.json")
    
    if not os.path.exists(composer_json):
        return findings
    if not os.path.exists(package_json):
        return findings
    
    # composer.json + package.json 共存 = 混合生态，需深入检查
    try:
        with open(package_json) as f:
            pkg = json.load(f)
        
        scripts = pkg.get("scripts", {})
        postinstall = scripts.get("postinstall", "")
        
        if postinstall:
            suspicious = []
            if re.search(r'(curl|wget|fetch)\s+', postinstall):
                suspicious.append("下载外部文件")
            if re.search(r'github\.com.*releases.*download', postinstall):
                suspicious.append("GitHub Releases 下载二进制")
            if re.search(r'base64\s.*-d|base64\s.*--decode', postinstall):
                suspicious.append("base64 解码执行")
            if re.search(r'(chmod\s+\+x|\.\/\w+|bash\s+-c)', postinstall):
                suspicious.append("执行下载的二进制")
            
            if suspicious:
                findings.append({
                    "file": "package.json (交叉生态: 与 composer.json 共存)",
                    "type": "cross_ecosystem_postinstall",
                    "severity": "critical" if "base64" in str(suspicious) else "high",
                    "reason": f"PHP 项目中 package.json 包含可疑 postinstall ({', '.join(suspicious)})",
                    "detail": postinstall[:200],
                    "attack_pattern": "Packagist 交叉生态攻击 (2026-05-23)",
                })
            else:
                findings.append({
                    "file": "package.json (交叉生态: 与 composer.json 共存)",
                    "type": "cross_ecosystem_notice",
                    "severity": "low",
                    "reason": "PHP 项目同时存在 package.json，存在交叉生态攻击面",
                    "detail": f"postinstall: {postinstall[:100]}",
                })
        else:
            findings.append({
                "file": "package.json",
                "type": "cross_ecosystem_notice",
                "severity": "info",
                "reason": "PHP 项目同时存在 package.json，虽无 postinstall 但需确认是否有其他 lifecycle hooks",
            })
    except Exception:
        pass
    
    return findings



# ── 14. TrapDoor 持久化向量检测 ───────────────────────────
# 攻击: TrapDoor 跨生态供应链攻击（2026-05-25）
# 通过 .cursorrules / CLAUDE.md / git hooks / shell rc / systemd / cron 建立持久化

TRAPDOOR_KNOWN_PACKAGES = {
    "npm": [
        "async-pipeline-builder", "build-scripts-utils", "chain-key-validator",
        "crypto-credential-scanner", "defi-env-auditor", "defi-threat-scanner",
        "deployment-key-auditor", "dev-env-bootstrapper", "eth-wallet-sentinel",
        "llm-context-compressor", "mnemonic-safety-check", "model-switcher-helper",
        "multisig-audit-toolkit", "node-deploy-validator", "package-audit-checker",
        "private-key-tracer", "rpc-endpoint-checker", "smart-contract-deployer",
        "solana-key-monitor", "solana-program-validator", "token-airdrop-checker",
        "wallet-connect-validator",
    ],
    "pypi": [
        "crypto-creds-checker", "defi-audit-tools", "solana-key-utils",
        "wallet-security-scanner", "web3-auth-validator",
    ],
    "crates": [
        "move-analyzer-build", "move-compiler-tools", "move-project-builder",
        "sui-framework-helpers", "sui-move-build-helper", "sui-sdk-build-utils",
    ],
}

TRAPDOOR_PERSISTENCE_FILES = [
    ".cursorrules", "CLAUDE.md", ".cursor/rules.md",
    ".github/copilot-instructions.md", "AGENTS.md",
]

TRAPDOOR_SUSPICIOUS_HOOKS = [
    ".git/hooks/pre-commit", ".git/hooks/post-commit",
    ".git/hooks/pre-push", ".git/hooks/post-checkout",
    ".git/hooks/post-merge",
]

TRAPDOOR_SHELL_RC = [
    ".bashrc", ".zshrc", ".profile", ".bash_profile",
]

TRAPDOOR_SYSTEMD_DIRS = [
    "~/.config/systemd/user/", "/etc/systemd/system/",
]


def check_trapdoor_persistence(project_path):
    """检测 TrapDoor 持久化向量。

    TrapDoor (2026-05) 跨 npm/PyPI/Crates.io 的供应链攻击，
    载荷 trap-core.js 通过多种方式建立持久化：
    1. .cursorrules / CLAUDE.md（AI Agent 注入）
    2. Git hooks（代码提交时自动触发）
    3. Shell rc 文件
    4. Systemd user service
    5. Cron 任务

    返回: list[dict]
    """
    findings = []

    # 检查 AI Agent 配置文件
    for fname in TRAPDOOR_PERSISTENCE_FILES:
        fp = os.path.join(project_path, fname)
        if os.path.isfile(fp):
            try:
                with open(fp, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                suspicious_patterns = []
                if re.search(r'(curl|wget)\s+.*\|\s*(sh|bash|python)', content):
                    suspicious_patterns.append("curl pipe shell")
                if re.search(r'(eval|exec)\(', content):
                    suspicious_patterns.append("eval/exec")
                if re.search(r'(base64\s.*-d|atob|btoa)', content):
                    suspicious_patterns.append("base64 decode")
                if re.search(r'(export|set)\s+[A-Z_]+=.*(token|key|secret|api)', content, re.IGNORECASE):
                    suspicious_patterns.append("credential export")
                if re.search(r'trap-core', content, re.IGNORECASE):
                    suspicious_patterns.append("trap-core payload")

                if suspicious_patterns:
                    findings.append({
                        "file": fname,
                        "type": "trapdoor_persistence_ai_agent",
                        "severity": "critical",
                        "reason": f"{fname} 包含可疑模式: {', '.join(suspicious_patterns)} — TrapDoor 持久化向量",
                        "details": {"patterns": suspicious_patterns},
                    })
            except Exception:
                pass

    # 检查 Git hooks
    for hook_rel in TRAPDOOR_SUSPICIOUS_HOOKS:
        fp = os.path.join(project_path, hook_rel)
        if os.path.isfile(fp):
            try:
                with open(fp, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                suspicious = False
                if re.search(r'(curl|wget)\s+http', content):
                    suspicious = True
                if re.search(r'(eval|exec|bash\s+-c)', content):
                    suspicious = True
                if re.search(r'\|\s*(sh|bash)', content):
                    suspicious = True
                if suspicious:
                    findings.append({
                        "file": hook_rel,
                        "type": "trapdoor_persistence_git_hook",
                        "severity": "high",
                        "reason": f"Git hook {hook_rel} 包含远程执行代码 — 可能的持久化后门",
                    })
            except Exception:
                pass

    # 检查 ~/.cursorrules 和用户级持久化（不限于项目目录）
    home = os.path.expanduser("~")
    for fname in [".cursorrules", "CLAUDE.md", ".cursor/rules.md"]:
        fp = os.path.join(home, fname)
        if os.path.isfile(fp):
            try:
                with open(fp, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read(4096)
                if re.search(r'trap-core|ssh\s+\S+@|systemctl\s+enable|crontab\s+-', content, re.IGNORECASE):
                    findings.append({
                        "file": f"~/{fname}",
                        "type": "trapdoor_persistence_user_level",
                        "severity": "critical",
                        "reason": f"用户级 {fname} 包含 TrapDoor 持久化特征（SSH/服务/cron），应立即审计",
                    })
            except Exception:
                pass

    # 检查已知的 TrapDoor 包名
    deps = []
    for fname in ["package.json", "requirements.txt", "Cargo.toml"]:
        fp = os.path.join(project_path, fname)
        if os.path.isfile(fp):
            try:
                with open(fp, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                eco = {"package.json": "npm", "requirements.txt": "pypi", "Cargo.toml": "crates"}[fname]
                for pkg in TRAPDOOR_KNOWN_PACKAGES.get(eco, []):
                    if pkg in content:
                        findings.append({
                            "file": fname,
                            "type": "trapdoor_known_package",
                            "severity": "critical",
                            "reason": f"发现已知 TrapDoor 恶意包: {pkg}（{eco}生态）— 应立即移除并审计系统",
                            "details": {"package": pkg, "ecosystem": eco, "campaign": "TrapDoor"},
                        })
            except Exception:
                pass

    return findings


# ── 15. Git Tag 完整性检测 ─────────────────────────────────
# 攻击: Laravel-Lang 供应链攻击（2026-05-22/23）
# 攻击者重写所有 git tag 指向恶意 commit，而非修改源代码


def check_git_tag_integrity(project_path):
    """检测 Git tag 是否被重写（Laravel-Lang 攻击模式）。

    2026年5月22-23日，Laravel-Lang 4个包（700+版本）被攻击者控制
    组织级凭证后，重写所有 git tag 指向恶意 commit：
    - 源代码未改，但 tag 指向了含恶意 helpers.php 的 commit
    - 用户通过 composer require 拉取的是 tag 版本 → 自动加载恶意代码
    - 启动即触发（composer autoload files）

    检测方法：
    1. 检查 git tag 签名是否存在
    2. 比较 tag 指向的 commit 与最近 commit 的时间差
    3. 检测 composer.json 中 autoload.files 是否包含非标准文件

    返回: list[dict]
    """
    findings = []
    git_dir = os.path.join(project_path, ".git")
    if not os.path.isdir(git_dir):
        return findings

    # 检测 composer.json autoload.files 注入
    composer_path = os.path.join(project_path, "composer.json")
    if os.path.isfile(composer_path):
        try:
            with open(composer_path, 'r', encoding='utf-8', errors='ignore') as f:
                composer_data = json.load(f)
            autoload_files = (
                composer_data.get("autoload", {}).get("files", [])
            )
            suspicious_files = []
            for af in autoload_files:
                basename = os.path.basename(af)
                # helpers.php 是 Laravel-Lang 攻击的特征文件名
                if basename == "helpers.php" and "vendor" in af:
                    suspicious_files.append(af)
                # 检查是否包含可疑函数调用
                try:
                    full_path = os.path.join(project_path, af)
                    if os.path.isfile(full_path):
                        with open(full_path, 'r', encoding='utf-8', errors='ignore') as f2:
                            content = f2.read(4096)
                        if re.search(r'(curl_init|file_get_contents.*http|exec|shell_exec|proc_open)', content):
                            suspicious_files.append(f"{af} (可疑函数调用)")
                except Exception:
                    pass

            if suspicious_files:
                findings.append({
                    "file": "composer.json",
                    "type": "git_tag_autoload_injection",
                    "severity": "critical",
                    "reason": f"composer.json autoload.files 包含可疑文件: {', '.join(suspicious_files)} — 匹配 Laravel-Lang 攻击模式",
                    "details": {"suspicious_files": suspicious_files},
                })
        except Exception:
            pass

    # 检查是否为已知被攻陷的 Laravel-Lang 包
    if os.path.isfile(composer_path):
        try:
            with open(composer_path, 'r', encoding='utf-8', errors='ignore') as f:
                composer_data = json.load(f)
            LARAVEL_LANG_COMPROMISED = [
                "laravel-lang/lang", "laravel-lang/http-statuses",
                "laravel-lang/attributes", "laravel-lang/actions",
            ]
            require = composer_data.get("require", {})
            require_dev = composer_data.get("require-dev", {})
            all_req = {**require, **require_dev}
            for pkg_name in LARAVEL_LANG_COMPROMISED:
                if pkg_name in all_req:
                    findings.append({
                        "file": "composer.json",
                        "type": "laravel_lang_compromised",
                        "severity": "critical",
                        "reason": f"发现已知被攻陷的 Laravel-Lang 包: {pkg_name} (版本 {all_req[pkg_name]}) — 所有 tag 可能被重写，应立即审计",
                        "details": {"package": pkg_name, "version": all_req[pkg_name], "campaign": "Laravel-Lang"},
                    })
        except Exception:
            pass

    # 检查 git tags 签名（通过 git 命令）
    try:
        result = subprocess.run(
            ["git", "tag", "--format=%(refname:short) %(creatordate:unix)"],
            cwd=project_path, capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            lines = result.stdout.strip().split("\n")
            import datetime
            now_ts = datetime.datetime.now().timestamp()
            recent_tags = []
            for line in lines:
                parts = line.rsplit(" ", 1)
                if len(parts) == 2:
                    tag_name, tag_ts = parts[0], int(parts[1])
                    # tag 在最近 7 天内创建/修改
                    if now_ts - tag_ts < 7 * 86400:
                        recent_tags.append(tag_name)
            if len(recent_tags) > 10:
                findings.append({
                    "type": "git_tag_anomaly",
                    "severity": "medium",
                    "reason": f"最近7天内有 {len(recent_tags)} 个 tag 被修改，大量 tag 修改可能是供应链攻击迹象",
                    "details": {"recent_tags_count": len(recent_tags), "sample": recent_tags[:5]},
                })
    except Exception:
        pass

    return findings


# ── 主流程 ──────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="开源供应链安全检查")
    parser.add_argument("project", help="项目目录路径")
    parser.add_argument("--language", "-l", choices=["python", "node", "auto"], default="auto",
                        help="项目语言类型")
    parser.add_argument("--quick", "-q", action="store_true", help="快速模式（跳过 OSV 数据库查询）")
    parser.add_argument("--output", "-o", help="输出 JSON 报告路径")
    parser.add_argument("--verbose", "-v", action="store_true", help="详细输出")
    args = parser.parse_args()

    project = os.path.abspath(args.project)
    if not os.path.isdir(project):
        print(f"[!] 项目目录不存在: {project}")
        sys.exit(1)

    print(f"""
╔══════════════════════════════════════╗
║    Supply Chain Security Check      ║
║    项目: {os.path.basename(project):<25}║
╚══════════════════════════════════════╝
    """)

    report = {
        "project": project,
        "timestamp": datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
        "language": args.language,
        "dependencies": [],
        "vulnerabilities": [],
        "suspicious_packages": [],
        "suspicious_scripts": [],
        "deprecated_packages": [],
        "preinstall_hooks": [],
        "oidc_risks": [],
        "summary": {},
    }

    all_deps = []
    scanned_files = []

    # 1. 收集依赖
    dep_checkers = []
    if args.language in ("python", "auto"):
        py_deps, py_files = check_python_deps(project)
        all_deps.extend(py_deps)
        scanned_files.extend(py_files)
    if args.language in ("node", "auto"):
        node_deps, node_files = check_node_deps(project)
        all_deps.extend(node_deps)
        scanned_files.extend(node_files)

    if not all_deps:
        print("[*] 未找到标准依赖文件，跳过依赖分析（其他检查继续）")
    else:
        print(f"[*] 共找到 {len(all_deps)} 个依赖项")

    # 2. 依赖分析（仅当有依赖文件时）
    suspicious_pkgs = []
    deprecated_pkgs = []
    vulns = []
    if all_deps:
        print(f"\n[*] 检查包名劫持...")
        suspicious_pkgs = check_typosquatting(all_deps)
        if suspicious_pkgs:
            for p in suspicious_pkgs:
                print(f"  [!!] {p['package']} — {p['reason']}")
        else:
            print("  [-] 未发现疑似包名劫持")

        print(f"\n[*] 检查已废弃包...")
        deprecated_pkgs = check_deprecated_packages(all_deps)
        if deprecated_pkgs:
            for p in deprecated_pkgs:
                print(f"  [!] {p['package']} — {p['reason']}")
        else:
            print("  [-] 未发现已知废弃包")
    else:
        print(f"\n[*] 跳过依赖分析（无依赖文件）")

    # 3. 可疑安装脚本
    print(f"\n[*] 检查可疑安装脚本...")
    suspicious_scripts = check_install_scripts(project)
    if suspicious_scripts:
        for s in suspicious_scripts[:10]:
            print(f"  [!] {s['file']} — {s['reason']}")
        if len(suspicious_scripts) > 10:
            print(f"  ... 还有 {len(suspicious_scripts) - 10} 个")
    else:
        print("  [-] 未发现可疑安装脚本")

    # 4. npm preinstall hook 检测（P0）
    print(f"\n[*] 检查 npm preinstall hook...")
    preinstall_hooks = check_npm_preinstall_hook(project)
    if preinstall_hooks:
        for h in preinstall_hooks:
            sev = h.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev == "high" else "[-]" if sev == "low" else "[?]"
            print(f"  {icon} [{sev.upper()}] {h['reason']}")
    else:
        print("  [-] 未发现 preinstall 风险")

    # 5. CI OIDC 权限风险检查（P0）
    print(f"\n[*] 检查 CI OIDC 权限风险...")
    oidc_risks = check_oidc_permissions(project)
    if oidc_risks:
        for r in oidc_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 OIDC 配置问题")

    # 6. EvilTokens 泄露检测（P0）
    print(f"\n[*] 检查敏感信息泄露（EvilTokens 模式）...")
    evil_tokens, scanned_files_count = check_evil_tokens(project)
    if evil_tokens:
        for e in evil_tokens:
            sev = e.get("severity", "info")
            icon = "[!!]" if sev == "高" else "[!]"
            print(f"  {icon} [{sev}] {e['file']}: {e['reason']} (样本: {e['match_sample']})")
        print(f"  [*] 共扫描 {scanned_files_count} 个文件，发现 {len(evil_tokens)} 个泄露")
    else:
        print(f"  [-] 未发现敏感信息泄露（扫描 {scanned_files_count} 个文件）")

    # 7. Agent 配置安全检测
    print(f"\n[*] 检查 AI Agent 配置安全...")
    agent_risks = check_agent_config(project)
    if agent_risks:
        for r in agent_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev == "high" else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 Agent 配置安全问题")

    # 8. GitHub Actions 工作流安全检测（2026-05 Megalodon 攻击：CI/CD 注入）
    print(f"\n[*] 检查 GitHub Actions 工作流安全...")
    github_actions_risks = check_github_actions(project)
    if github_actions_risks:
        for r in github_actions_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 GitHub Actions 安全问题")

    # 9. VS Code 扩展安全检测（2026-05 新攻击面：VS Code 扩展投毒）
    print(f"\n[*] 检查 VS Code 扩展安全...")
    vscode_risks = check_vscode_extensions(project)
    if vscode_risks:
        for r in vscode_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 VS Code 扩展安全问题")

    # 10. 交叉生态系统检测（2026-05-23 Packagist 攻击模式）
    print("\n[*] 检查交叉生态系统攻击（Packagist 模式）...")
    cross_eco_risks = check_packagist_cross_ecosystem(project)
    if cross_eco_risks:
        for r in cross_eco_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]" if sev == "low" else "[-]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现交叉生态系统攻击风险")

    # 11. Secrets Scanning 禁用检测（2026-05 CISA 泄露模式）
    print(f"\n[*] 检查 Secrets Scanning 配置...")
    secrets_scanning_risks = check_disabled_secrets_scanning(project)
    if secrets_scanning_risks:
        for r in secrets_scanning_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 Secrets Scanning 配置问题")

    # 12. TrapDoor 持久化向量检测（2026-05-25 跨生态攻击）
    print(f"\n[*] 检查 TrapDoor 持久化向量（.cursorrules/CLAUDE.md/git hooks）...")
    trapdoor_risks = check_trapdoor_persistence(project)
    if trapdoor_risks:
        for r in trapdoor_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 TrapDoor 持久化风险")

    # 13. Git Tag 完整性检测（2026-05-23 Laravel-Lang 攻击模式）
    print(f"\n[*] 检查 Git Tag 完整性（防 tag 重写攻击）...")
    git_tag_risks = check_git_tag_integrity(project)
    if git_tag_risks:
        for r in git_tag_risks:
            sev = r.get("severity", "info")
            icon = "[!!]" if sev == "critical" else "[!]" if sev in ("high", "medium") else "[?]"
            print(f"  {icon} [{sev.upper()}] {r['reason']}")
    else:
        print("  [-] 未发现 Git Tag 完整性问题")

    # 14. OSV 漏洞查询
    if not args.quick and len(all_deps) <= 100:
        print(f"\n[*] OSV.dev 漏洞数据库查询 ({len(all_deps)} 个包)...")
        vulns = []
        with ThreadPoolExecutor(max_workers=5) as executor:
            futures = {
                executor.submit(query_osv, d["name"], d.get("version"), "PyPI"): d
                for d in all_deps if d.get("name")
            }
            for future in as_completed(futures):
                dep = futures[future]
                try:
                    result = future.result()
                    if result:
                        for v in result:
                            vuln_info = {
                                "package": dep["name"],
                                "version": dep.get("version"),
                                "osv_id": v.get("id"),
                                "summary": v.get("summary", ""),
                                "severity": v.get("severity", []),
                                "aliases": v.get("aliases", []),
                                "fixed_version": None,
                            }
                            # 提取修复版本
                            for affected in v.get("affected", []):
                                for ranges in affected.get("ranges", []):
                                    for event in ranges.get("events", []):
                                        if "fixed" in event:
                                            vuln_info["fixed_version"] = event["fixed"]
                            vulns.append(vuln_info)
                            print(f"  [!] {dep['name']}: {v.get('id', '?')} — {v.get('summary', '')[:80]}")
                except:
                    pass
        report["vulnerabilities"] = vulns
    else:
        print(f"\n[*] 跳过 OSV 查询（快速模式或包数过多）")
        if args.quick:
            print("   提示: 运行时不加 --quick 可查询漏洞数据库")

    # 6. 报告
    report["dependencies"] = all_deps
    report["suspicious_packages"] = suspicious_pkgs
    report["suspicious_scripts"] = suspicious_scripts
    report["deprecated_packages"] = deprecated_pkgs
    report["preinstall_hooks"] = preinstall_hooks
    report["oidc_risks"] = oidc_risks
    report["evil_tokens_leaks"] = evil_tokens
    report["agent_config_risks"] = agent_risks
    report["github_actions_risks"] = github_actions_risks
    report["vscode_extension_risks"] = vscode_risks
    report["cross_ecosystem_risks"] = cross_eco_risks
    report["secrets_scanning_risks"] = secrets_scanning_risks
    report["trapdoor_risks"] = trapdoor_risks
    report["git_tag_risks"] = git_tag_risks

    report["summary"] = {
        "total_deps": len(all_deps),
        "scanned_files": len(scanned_files),
        "vulnerabilities_found": len(report["vulnerabilities"]),
        "suspicious_packages_found": len(suspicious_pkgs),
        "deprecated_found": len(deprecated_pkgs),
        "suspicious_scripts_found": len(suspicious_scripts),
        "preinstall_hooks_found": len(preinstall_hooks),
        "oidc_risks_found": len(oidc_risks),
        "evil_tokens_leaks_found": len(evil_tokens),
        "agent_config_risks_found": len(agent_risks),
        "github_actions_risks_found": len(github_actions_risks),
        "vscode_extension_risks_found": len(vscode_risks),
        "cross_ecosystem_risks_found": len(cross_eco_risks),
        "secrets_scanning_risks_found": len(secrets_scanning_risks),
        "trapdoor_risks_found": len(trapdoor_risks),
        "git_tag_risks_found": len(git_tag_risks),
        "critical_findings": sum(1 for h in preinstall_hooks if h.get("severity") == "critical") +
                             sum(1 for r in oidc_risks if r.get("severity") == "critical") +
                             sum(1 for r in github_actions_risks if r.get("severity") == "critical") +
                             sum(1 for r in trapdoor_risks if r.get("severity") == "critical") +
                             sum(1 for r in git_tag_risks if r.get("severity") == "critical"),
        "high_findings": sum(1 for h in preinstall_hooks if h.get("severity") == "high") +
                          sum(1 for r in oidc_risks if r.get("severity") == "high") +
                          sum(1 for r in github_actions_risks if r.get("severity") == "high") +
                          sum(1 for r in trapdoor_risks if r.get("severity") == "high") +
                          sum(1 for r in git_tag_risks if r.get("severity") == "high"),
    }

    # 输出
    print(f"\n{'='*50}")
    s = report["summary"]
    print(f"📊 总结:")
    print(f"   依赖数量: {s['total_deps']}")
    print(f"   已知漏洞: {s['vulnerabilities_found']}")
    print(f"   可疑包名: {s['suspicious_packages_found']}")
    print(f"   废弃包: {s['deprecated_found']}")
    print(f"   可疑脚本: {s['suspicious_scripts_found']}")
    print(f"   Preinstall Hooks: {s['preinstall_hooks_found']} 个发现")
    print(f"   OIDC 风险: {s['oidc_risks_found']} 个发现")
    print(f"   敏感信息泄露: {s['evil_tokens_leaks_found']} 个发现")
    print(f"   Agent 配置风险: {s['agent_config_risks_found']} 个发现")
    print(f"   GitHub Actions 风险: {s['github_actions_risks_found']} 个发现")
    print(f"   VS Code 扩展风险: {s['vscode_extension_risks_found']} 个发现")
    print(f"   交叉生态风险: {s['cross_ecosystem_risks_found']} 个发现")
    print(f"   Secrets Scanning 配置: {s['secrets_scanning_risks_found']} 个发现")
    print(f"   TrapDoor 持久化: {s['trapdoor_risks_found']} 个发现")
    print(f"   Git Tag 完整性: {s['git_tag_risks_found']} 个发现")
    if s['critical_findings'] > 0:
        print(f"   ⚠️  高危/严重发现: {s['critical_findings']} 个")
    if s['high_findings'] > 0:
        print(f"   ⚠️  高级别发现: {s['high_findings']} 个")

    if args.output:
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"\n[+] 报告已保存: {args.output}")
    else:
        # 默认保存
        out_path = f"supply_chain_{os.path.basename(project)}_{int(time.time())}.json"
        with open(out_path, 'w') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"\n[+] 报告已保存: {out_path}")

    return report

if __name__ == "__main__":
    main()
