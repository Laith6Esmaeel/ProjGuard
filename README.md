# ProjGuard

أداة سطر أوامر (CLI) سريعة بلغة **Rust** لتحليل المشاريع، إحصاء الكود، كشف الأسرار المكشوفة (مع دعم `RegexSet` و`allowlist`)، فحص جاهزية النشر (`doctor`)، مقارنة اللقطات (`diff`)، وتنظيف الملفات المؤقتة/المكررة بأمان (`clean-preview`).

## المزايا الرئيسية
- **قراءة متدفقة (`BufReader`) ومعالجة متوازية (`rayon`)** مع احترام `.gitignore`.
- **إعدادات لكل مشروع** عبر `.projguard.toml`.
- **مخرجات متعددة:** `text`، `json`، `markdown`، و**SARIF 2.1.0** لدمجها مع GitHub Code Scanning.
- **إلغاء نظيف (`ctrlc`)** ومؤشر تقدم (`indicatif`).
- **اختبارات شاملة** (`cargo test`) وفحص جودة (`cargo clippy`).

## التثبيت
```bash
cargo install --path . --force


أو حمّل النسخة الجاهزة لنظامك من GitHub Releases.
projguard init --path .
projguard scan --path . --format markdown --output report.md
projguard scan --path . --format sarif --output projguard.sarif
projguard doctor --path .
projguard scan --path . --format json --output baseline.json
projguard diff --path . --baseline baseline.json
projguard clean-preview --path .