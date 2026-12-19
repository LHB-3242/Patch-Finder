# Patch Finder

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white)
![Windows](https://img.shields.io/badge/OS-Windows-0078D6?style=flat-square&logo=windows&logoColor=white)

A simple Windows tool to find, install, and roll back game translation patches. It automatically detects your games from **Steam**, **Epic Games**, and **GOG**.

### Features
- Searches **GitHub** and **Bing** out of the box (optional **Serper / Google** or **Brave** API key in Settings for better results).
- Supports **14 target languages**.
- Full backup and rollback (restores replaced files and removes added ones).
- Basic ZIP safety checks and local API key protection (**Windows DPAPI**).
- 5 themes and 3 UI languages (**EN / ES / AR**).

### How to run
```bash
pip install pywebview requests
python Patch-Finder.py
```

> **Note:** If you add an API key in Settings, it's saved locally in `config.json`. Don't share or commit that file.

---

<div dir="rtl">

### بالعربي

أداة ويندوز بسيطة للبحث عن تعريبات وترجمات الألعاب، وتركيبها، واستعادة الملفات الأصلية إذا ما ضبطت. تقرأ ألعابك تلقائياً من **Steam** و**Epic** و**GOG**.

- تبحث في **GitHub** و**Bing** (وتقدر تحط مفتاح **Serper** أو **Brave** في الإعدادات لنتائج أدق).
- تدعم **14 لغة** للبحث، و**3 لغات** للواجهة، و**5 ثيمات**.
- تحفظ نسخة احتياطية كاملة (ترجع الملفات القديمة وتحذف الجديدة).

**التشغيل:**
</div>

```bash
pip install pywebview requests && python Patch-Finder.py
```

<img width="1138" height="694" alt="image" src="https://github.com/user-attachments/assets/bbeac172-d1c2-4701-b6f1-350aab0171fa" />
