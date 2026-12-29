import streamlit as st
import re
from urllib.parse import urlparse

# إعداد الصفحة
st.set_page_config(page_title="فاحص الروابط", page_icon="🛡️", layout="centered")

st.title("🛡️ فاحص الروابط الآمن")
st.write("الصق أي رابط وصلك في الجوال (واتساب، رسائل، إلخ) عشان تفحصه قبل لا تفتحه.")

# قوائم الفحص
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "shorturl.at", "rb.gy"]
SUSPICIOUS_WORDS = ["login", "verify", "update", "secure", "account", "bank", "paypal", "paypa1", "free", "gift", "prize", "win", "confirm", "password", "signin", "wallet", "crypto", "stc", "rajhi", "absher"]
RISKY_TLDS = [".xyz", ".top", ".click", ".loan", ".work", ".gq", ".ml", ".cf", ".tk", ".ga", ".zip", ".mov"]

def analyze_url(url: str):
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    path = parsed.path.lower()
    full = url.lower()

    score = 0
    reasons = []

    # 1. فحص HTTPS
    if parsed.scheme != "https":
        score += 2
        reasons.append("الرابط لا يستخدم اتصال آمن (HTTPS).")

    # 2. فحص استخدام IP بدل اسم موقع
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    if re.match(ip_pattern, domain.split(":")[0]):
        score += 4
        reasons.append("الرابط يستخدم رقم IP بدل اسم موقع رسمي (علامة تصيّد قوية).")

    # 3. فحص اختصار الروابط
    if any(s in domain for s in SHORTENERS):
        score += 2
        reasons.append("الرابط مختصر، وهذا يخفي الوجهة الحقيقية للموقع.")

    # 4. فحص علامة @ (خدعة لتغيير الدومين)
    if "@" in full:
        score += 4
        reasons.append("الرابط يحتوي على علامة (@) وهذي حركة مشهورة لخداع المستخدم.")

    # 5. فحص طول الرابط
    if len(url) > 75:
        score += 1
        reasons.append("الرابط طويل بشكل غير طبيعي.")

    # 6. فحص عدد النطاقات الفرعية (Subdomains)
    if domain.count(".") >= 4:
        score += 2
        reasons.append("الدومين فيه نقاط كثيرة بشكل مريب.")

    # 7. فحص الكلمات المشبوهة
    found_words = [w for w in SUSPICIOUS_WORDS if w in domain or w in path]
    if found_words:
        score += 2
        reasons.append(f"يحتوي على كلمات غالباً تُستخدم في التصيّد: {', '.join(found_words[:4])}")

    # 8. فحص الامتدادات المشبوهة
    if any(domain.endswith(tld) for tld in RISKY_TLDS):
        score += 2
        reasons.append("نهاية الرابط (الامتداد) غير موثوقة ويكثر استخدامها في المواقع الوهمية.")

    return score, reasons, domain

# واجهة الإدخال
url_input = st.text_input("الرابط:", placeholder="مثال: https://example.com")

if st.button("افحص الرابط 🔍", use_container_width=True):
    if not url_input.strip():
        st.warning("الرجاء لصق رابط أولاً.")
    else:
        score, reasons, domain = analyze_url(url_input)
        st.markdown("---")
        st.write(f"**الدومين الأساسي:** `{domain}`")

        if score == 0:
            st.success("✅ **غالباً آمن:** ما ظهر في الرابط أي علامات خطر واضحة.")
        elif score <= 3:
            st.warning("⚠️ **مشبوه / انتبه:** فيه ملاحظات تستحق الحذر قبل الفتح.")
        else:
            st.error("🚨 **خطير! لا تفتحه:** الرابط فيه مؤشرات قوية إنه تصيّد أو موقع وهمي.")

        if reasons:
            st.subheader("الأسباب:")
            for r in reasons:
                st.write(f"- {r}")

st.markdown("---")
st.caption("ملاحظة: الفحص هذا مبدئي ويعتمد على شكل الرابط فقط بدون إرساله لأي جهة خارجية.")