# 🔒 Supply Chain Security Scanner

**16-module supply chain security scanner for npm, PyPI, Composer, GitHub Actions.**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## 🚀 Quick Start

```bash
pip install -r requirements.txt
python3 supply_chain_check.py /path/to/your/project
```

## 📊 What It Scans (16 Modules)

| Module | Description |
|--------|-------------|
| npm hooks | Preinstall/postinstall malicious scripts |
| PyPI risks | setup.py code execution, optional deps |
| Composer attacks | Autoload injection, cross-ecosystem |
| GitHub Actions | Workflow injection, OIDC permission abuse |
| Sigstore | Signature verification + SLSA compliance |
| EvilTokens | API key/secrets leak detection |
| OSS supply chain | Dependency risk assessment |
| CI/CD config | Build pipeline security baseline |
| VS Code extensions | Malicious extension detection |
| Packagist cross-eco | Cross-ecosystem attack patterns |
| Git tag integrity | Tag signature verification |
| Agent config | AI agent security audit |
| ...and 4 more | See full docs |

## 📈 Professional Edition

Need deeper analysis, PDF reports, or CI/CD integration?

👉 **[Get the Pro Version on Lemon Squeezy](https://lemonsqueezy.com)** ← REPLACE WITH YOUR LINK

- ✅ Detailed PDF reports (HIGH/MEDIUM/LOW)
- ✅ Fix recommendations for every finding
- ✅ CI/CD pipeline integration
- ✅ 30-day guarantee
- ✅ Monthly updates for new attack patterns

## 📝 Example Output

```
╔══════════════════════════════════════╗
║    Supply Chain Security Check       ║
╚══════════════════════════════════════╝

✅ npm hooks ........... PASS
✅ PyPI risks .......... PASS  
⚠️ Composer attacks ... 2 suspicious
❌ GitHub Actions ...... 1 HIGH (OIDC)
❌ Secrets leak ........ 3 HIGH (API Keys)

  498 files | 2 HIGH | 1 MEDIUM | 13 PASS
```

## 📄 License

MIT — free for personal and commercial use.

---

Built with ❤️ by [@hlbchina1](https://github.com/hlbchina1)
