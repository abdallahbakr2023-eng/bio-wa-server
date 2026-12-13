---
title: Bio WhatsApp Server
emoji: 🧬
colorFrom: red
colorTo: pink
sdk: docker
app_port: 7860
pinned: false
---

# Bio WhatsApp Server (v12.9) — مجاني 100% على مدار 24 ساعة

سيرفر واتساب مجاني لمنصة **أ/ عبدالله أبوبكر (`abdallah-bio.top`)**:
- إرسال رسائل الحصص والامتحانات والإعلانات مباشرة على واتساب الطلاب (بطابور حماية ضد الحظر).
- إرسال أكواد التحقق **OTP (6 أرقام)** لتأكيد الحساب الجديد، نسيان كلمة السر، وتأكيد الجهاز الجديد.
- حفظ جلسة واتساب تلقائياً في Supabase (`wa_auth`) عشان ما تطلبش مسح QR من جديد بعد أي إعادة تشغيل!

## التشغيل المجاني 24 ساعة على Hugging Face Spaces (بدون كارت بنكي):
1. افتح [huggingface.co/new-space](https://huggingface.co/new-space) واعمل Space جديد:
   - **Space name:** `bio-wa-server`
   - **Visibility:** **Public** (مطلوب عشان المنصة تكلمه؛ بياناتك محمية بالأسرار + تحقق Supabase JWT)
   - **SDK:** **Docker (Blank)**
2. ارفع الملفات الأربعة دول جوه الـ Space (`Files → Add file → Upload files`):
   - `Dockerfile`
   - `package.json`
   - `server.js`
   - `README.md`
3. من **Settings → Variables and secrets → New secret** أضف السرّين دول:
   - `SUPABASE_URL` = `https://wacsvktvjjhrkskfpatp.supabase.co`
   - `SUPABASE_SERVICE_ROLE_KEY` = (من Supabase → Project Settings → API → `service_role` secret)
   - *(اختياري)* `SUPABASE_ANON_KEY` = `sb_publishable_6pM_FMo43eQ0s6-cE5d2RA_J8c_GX1J`
4. استنى دقيقة لحد ما الـ Space يبقى **Running** ← انسخ رابطه (شبه `https://YOURUSER-bio-wa-server.hf.space`) ← حطه في المنصة جوه **🎛️ تحكم المنصة → 💬 واتساب المجاني** وامسح الـ QR من رقم واتساب ثانوي خاص بالمنصة!
5. *(عشان السيرفر ميعملش Sleep أبداً)*: اعمل Ping مجاني كل 10 دقايق لـ `https://YOURUSER-bio-wa-server.hf.space/health` على [cron-job.org](https://cron-job.org) أو [uptimerobot.com](https://uptimerobot.com) ببلاش!
