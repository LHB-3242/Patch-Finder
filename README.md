Patch Finder

Simple Windows tool to find, install, and roll back game translation patches. It automatically picks up games from Steam, Epic, and GOG.

Features

Searches GitHub and Bing (plus optional Serper/Google or Brave API keys for better results).

Supports 14 target languages.

Full backup and rollback (restores replaced files and removes added ones).

Basic ZIP safety checks and local key protection (Windows DPAPI).

5 themes and 3 UI languages (EN, ES, AR).

How to run

pip install pywebview requests
python patch_manager.py


Note: If you add an API key in Settings, it saves locally in config.json. Don't share or commit that file.

بالعربي

أداة ويندوز بسيطة للبحث عن تعريبات وترجمات الألعاب، وتركيبها، واستعادة الملفات الأصلية إذا ما ضبطت. تقرأ ألعابك تلقائياً من Steam وEpic وGOG.

تبحث في GitHub وBing (وتقدر تحط مفتاح Serper أو Brave في الإعدادات لنتائج أدق).

تدعم 14 لغة بحث، و3 لغات للواجهة، و5 ثيمات.

تحفظ نسخة احتياطية كاملة (ترجع الملفات القديمة وتحذف الجديدة).

التشغيل:

pip install pywebview requests && python patch_manager.py
