import csv
import pickle
import numpy as np
import requests
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import cross_val_score, train_test_split
from ml_detector import extract_url_features, MODEL_PATH

DATASET_CSV = "phishing_dataset.csv"

LEGITIMATE_URLS = [
    "https://www.facebook.com/login/",
    "https://www.facebook.com/recover/initiate/",
    "https://www.instagram.com/accounts/login/",
    "https://web.whatsapp.com/",
    "https://accounts.google.com/signin/v2/identifier",
    "https://mail.google.com/mail/u/0/",
    "https://www.paypal.com/signin",
    "https://appleid.apple.com/sign-in",
    "https://login.microsoftonline.com/",
    "https://github.com/login",
    "https://www.netflix.com/in/login",
    "https://www.amazon.in/ap/signin",
    "https://www.flipkart.com/account/login",
    "https://www.onlinesbi.sbi/personal/index.html",
    "https://netbanking.hdfcbank.com/netbanking/",
    "https://infinity.icicibank.com/corp/AuthenticationController",
    "https://omni.axisbank.co.in/axisretailbanking/",
    "https://netbanking.kotak.com/knb2/",
    "https://paytm.com/recharge",
    "https://www.phonepe.com/business-solutions/",
    "https://www.npci.org.in/what-we-do/upi/product-overview",
    "https://uidai.gov.in/en/my-aadhaar/get-aadhaar.html",
    "https://www.irctc.co.in/nget/train-search",
    "https://psncet.ac.in",
    "https://www.annauniv.edu/academics.php",
    "https://www.nptel.ac.in/courses",
    "https://www.wikipedia.org/wiki/QR_code",
    "https://stackoverflow.com/questions/tagged/python",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.cloudflare.com/en-in/",
    "https://www.speedtest.net/",
    "https://www.behance.net/",
    "https://www.slideshare.net/",
    "https://sourceforge.net/projects/",
    "https://www.cpanel.net/",
    "https://www.php.net/manual/en/",
    "https://www.w3.org/Standards/",
    "https://www.mozilla.org/en-US/firefox/",
    "https://www.coursera.org/browse/computer-science",
    "https://www.udemy.com/topic/python/",
    "https://www.linkedin.com/login",
    "https://x.com/i/flow/login",
    "https://www.reddit.com/login/",
    "https://discord.com/login",
    "https://open.spotify.com/",
    "https://www.zomato.com/chennai",
    "https://www.swiggy.com/restaurants",
    "https://www.makemytrip.com/flights/",
    "https://www.indiapost.gov.in/vas/Pages/IndiaPostHome.aspx",
    "https://parivahan.gov.in/parivahan/",
    "https://www.incometax.gov.in/iec/foportal/",
    "https://razorpay.com/payment-gateway/",
    "https://www.zoho.com/mail/login.html",
    "https://www.freshworks.com/",
    "https://www.tcs.com/careers",
    "https://www.infosys.com/investors.html",
    "https://www.wipro.com/",
    "https://www.hcltech.com/",
    "https://www.nasa.gov/",
    "https://www.bbc.com/news",
    "https://www.thehindu.com/",
    "https://timesofindia.indiatimes.com/",
    "https://www.ndtv.com/",
    "https://www.espncricinfo.com/",
    "https://www.kaggle.com/datasets",
    "https://huggingface.co/models",
    "https://pytorch.org/docs/stable/index.html",
    "https://scikit-learn.org/stable/",
    "https://flask.palletsprojects.com/en/stable/",
    "https://opencv.org/",
    "https://www.npmjs.com/",
    "https://vercel.com/login",
    "https://dashboard.render.com/login",
    "https://www.mongodb.com/atlas",
    "https://firebase.google.com/",
    "https://console.cloud.google.com/",
    "https://aws.amazon.com/console/",
    "https://portal.azure.com/",
    "https://www.digitalocean.com/login",
    "https://www.canva.com/login/",
]

CURATED_PHISHING_URLS = [
    "http://fblogins.net/",
    "https://fblogins.net/auth/login.php",
    "http://fb-security-login.net/",
    "https://facebook-login-verify.net/checkpoint",
    "http://m-facebook-login.com/recover",
    "https://fb-account-appeal.org/signin",
    "http://insta-badge-verify.net/login",
    "https://instagram-security-help.com/auth",
    "http://whatsapp-web-verify.net/qr",
    "https://google-account-security-alert.net/signin",
    "http://gmail-storage-update.com/login",
    "https://paypal-account-limited.net/webapps/mpp/signin",
    "http://paypa1-secure-login.xyz/verify-kyc",
    "https://apple-icloud-findmy.net/login",
    "http://microsoft-365-auth-verify.com/login",
    "https://outlook-webmail-update.net/owa",
    "http://netflix-payment-declined.net/login",
    "https://amazon-in-account-verify.net/ap/signin",
    "http://flipkart-reward-claim.net/login",
    "http://sbi-yono-kyc-update.com/login.php",
    "https://onlinesbi-secure-verify.net/retail",
    "http://hdfc-netbanking-kyc.com/login",
    "https://icici-ibank-verify.net/auth",
    "http://axisbank-card-block-alert.com/verify",
    "https://paytm-wallet-kyc-update.net/login",
    "http://phonepe-cashback-claim.com/upi",
    "https://gpay-reward-verify.net/claim",
    "http://uidai-aadhaar-update.net/verify",
    "https://irctc-refund-portal.net/login",
    "http://192.168.1.45/icici/banking/login.html",
    "http://103.45.88.12:8080/webmail/login",
    "http://www.google.com@evil-phish-portal.site/signin",
    "https://xn--pypal-4ve.com/account/update",
    "http://sbi-kyc-update-online.tk/login.php",
    "https://hdfc-netbanking-verify.top/auth/otp",
    "http://secure-paytm-cashback-claim.xyz/wallet",
    "https://phonepe-refund-support.online/claim-now",
    "http://account.verify.login.secure-bank-portal.xyz/session",
    "https://login-verify-wallet-security-check-99812.xyz/auth",
    "http://parivahan-echallan-fine-pay.tk/card",
    "https://incometax-refund-approve-now.top/netbanking",
]


def fetch_live_phishing_feeds(max_per_feed: int = 450) -> list[str]:
    """Download active verified phishing URLs from OpenPhish & Phishunt public feeds."""
    feeds = [
        ("OpenPhish", "https://openphish.com/feed.txt"),
        ("Phishunt", "https://phishunt.io/feed.txt"),
    ]
    collected = []
    for name, feed_url in feeds:
        try:
            resp = requests.get(feed_url, timeout=8, headers={"User-Agent": "QR-Shield-Trainer/2.0"})
            if resp.status_code == 200:
                lines = [
                    line.strip()
                    for line in resp.text.splitlines()
                    if line.strip().startswith(("http://", "https://"))
                ]
                collected.extend(lines[:max_per_feed])
                print(f"[+] Fetched {min(len(lines), max_per_feed)} phishing URLs from {name}")
        except Exception as e:
            print(f"[!] Could not reach {name} ({e}) — continuing with local dataset")
    return collected


def build_and_train(fetch_live_feeds: bool = True) -> dict:
    legit = list(dict.fromkeys(LEGITIMATE_URLS))
    phish = list(dict.fromkeys(CURATED_PHISHING_URLS))

    if fetch_live_feeds:
        live_phish = fetch_live_phishing_feeds(max_per_feed=450)
        phish = list(dict.fromkeys(phish + live_phish))

    if len(phish) > len(legit) * 2:
        multiplier = max(1, len(phish) // len(legit))
        balanced_legit = (legit * multiplier)[: len(phish)]
    else:
        balanced_legit = legit

    rows = [(u, 0) for u in balanced_legit] + [(u, 1) for u in phish]

    with open(DATASET_CSV, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(rows)

    X = np.array([extract_url_features(u) for u, _ in rows])
    y = np.array([lbl for _, lbl in rows])

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=12,
        min_samples_split=2,
        random_state=42,
        n_jobs=-1,
    )

    cv_scores = cross_val_score(clf, X, y, cv=5)
    accuracy = round(float(cv_scores.mean()) * 100, 2)

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    print("\n--- Validation Report (20% Holdout Test Set) ---")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

    clf.fit(X, y)

    bundle = {
        "model": clf,
        "accuracy": accuracy,
        "dataset_size": len(rows),
        "legitimate_count": len(balanced_legit),
        "phishing_count": len(phish),
    }

    with open(MODEL_PATH, "wb") as f:
        pickle.dump(bundle, f)

    print(f"[✓] Saved {len(rows)} rows to {DATASET_CSV}")
    print(f"[✓] Trained & saved {MODEL_PATH} (5-Fold CV Accuracy: {accuracy}%)")
    return bundle


if __name__ == "__main__":
    build_and_train(fetch_live_feeds=True)