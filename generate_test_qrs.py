import os
import qrcode

os.makedirs("test_qrs", exist_ok=True)

test_cases = {
    "1_safe_college_site.png": "https://psncet.ac.in",
    "2_phishing_lookalike_url.png": "http://paypa1-secure-login.xyz/verify-kyc",
    "3_upi_refund_scam.png": "upi://pay?pa=helpdesk.refund@okicici&pn=Customer%20Support&am=4999&cu=INR&tn=Cashback%20Refund%20Claim",
    "4_suspicious_personal_store_upi.png": "upi://pay?pa=ravi.kumar99@okaxis&pn=City%20Medical%20Store&cu=INR",
}

for filename, payload in test_cases.items():
    img = qrcode.make(payload)
    img.save(os.path.join("test_qrs", filename))
    print(f"Created test_qrs/{filename}")