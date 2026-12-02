# Vanta Hacker X

تطبيق أندرويد للأمن السيبراني وتشخيص الشبكات (Kotlin + Jetpack Compose + Firebase + Room).

## الحصول على رابط تثبيت APK مباشرة من GitHub (بدون متجر Play وبدون 25$)

1. ادفع المشروع إلى مستودع **GitHub** الخاص بك (من قائمة **Settings -> Push to GitHub** في AI Studio).
2. بعد الرفع مباشرة، افتح تبويب **Actions** في GitHub وشاهد تشغيل **Build Vanta Hacker X APK** تلقائياً (يقوم بفك `debug.keystore.base64` وتشغيل الاختبارات وبناء `Vanta-Hacker-X.apk`).
3. بعد اكتمال البناء بعلامة ✅:
   - حمل ملف الـ APK من **Releases -> Vanta Hacker X (Direct APK)** للحصول على رابط تنزيل مباشر تشاركه مع أي شخص:
     `https://github.com/<USERNAME>/<REPO>/releases/latest/download/Vanta-Hacker-X.apk`
   - أو نزّل الملف مباشرة من **Artifacts -> Vanta-Hacker-X-APK** أسفل نتيجة الـ Action.

## البناء المحلي عبر سطر الأوامر

```bash
tr -d '\r\n ' < debug.keystore.base64 | base64 -d > debug.keystore
gradle :app:testDebugUnitTest :app:assembleDebug
```
سيتم توليد الملف في: `app/build/outputs/apk/debug/app-debug.apk`
