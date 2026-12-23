"""Train the PhishGuard AI/ML phishing URL classifier.

Generates a deterministic, balanced, realistic dataset of 2,600+ URLs offline
(benign + diverse phishing patterns including typosquatting, homoglyphs, raw IPs,
credential-harvesting paths, URL shorteners, high-risk TLDs, and high-entropy hosts),
trains a RandomForestClassifier, prints evaluation metrics, and saves the artifact
to backend/ml/model.joblib.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

CURRENT_DIR = Path(__file__).resolve().parent
if str(CURRENT_DIR.parent) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR.parent))

from ml.features import (  # noqa: E402
    FEATURE_NAMES,
    SUSPICIOUS_TLDS,
    TOP_BRANDS,
    URL_SHORTENERS,
    extract_features,
    features_to_vector,
)

LEGIT_DOMAINS = [
    *TOP_BRANDS,
    "wikipedia.org",
    "stackoverflow.com",
    "mozilla.org",
    "python.org",
    "npmjs.com",
    "pypi.org",
    "bbc.com",
    "nytimes.com",
    "reuters.com",
    "theguardian.com",
    "mit.edu",
    "stanford.edu",
    "nasa.gov",
    "nih.gov",
    "who.int",
    "docs.python.org",
    "developer.mozilla.org",
    "news.ycombinator.com",
    "arxiv.org",
    "gitlab.com",
    "bitbucket.org",
    "vercel.com",
    "netlify.com",
    "digitalocean.com",
    "aws.amazon.com",
    "cloud.google.com",
    "azure.microsoft.com",
    "openai.com",
    "anthropic.com",
    "medium.com",
    "substack.com",
    "spotify.com",
    "slack.com",
    "zoom.us",
    "notion.so",
    "figma.com",
    "canva.com",
    "airbnb.com",
    "uber.com",
    "ebay.com",
    "walmart.com",
    "target.com",
    "bestbuy.com",
    "espn.com",
    "cnn.com",
]

LEGIT_PATHS = [
    "",
    "/",
    "/about",
    "/docs",
    "/docs/getting-started",
    "/blog/2025/release-notes",
    "/pricing",
    "/features",
    "/contact",
    "/help",
    "/careers",
    "/news/technology",
    "/products/overview",
    "/developers/api",
    "/en-us/documentation",
    "/search?q=python+tutorial",
    "/wiki/Phishing",
    "/questions/123456/how-to-use-fastapi",
    "/repos/fastapi/fastapi",
    "/explore",
    "/downloads",
    "/terms",
    "/privacy",
    "/status",
    "/login",  # Realistic benign URLs with login/account paths to avoid overfitting on single keywords
    "/account",
    "/support",
    "/security",
]

LEGIT_SUBDOMAINS = ["", "", "", "www.", "docs.", "blog.", "app.", "api.", "help.", "news.", "en."]

PHISH_BRAND_SPOOF_TEMPLATES = [
    "http://{brand_label}-verify-account.{tld}/login?session={tok}",
    "https://{brand_label}.secure-login-{rand}.{tld}/signin/verify",
    "http://{typo_label}.{tld}/account/update/{tok}",
    "https://{typo_label}-auth.{tld}/confirm-identity?id={num}",
    "http://login.{brand_label}.com.{rand_word}-{tld_alt}.{tld}/auth",
    "https://secure-{brand_label}-billing.{tld}/unlock?email=user%40domain.com&token={tok}",
    "http://{brand_label}.com.verify-{rand}.{tld}/webscr?cmd=_login-run&dispatch={tok}",
    "https://https-{brand_label}-support.{tld}/reset-password?code={num}",
    "http://{typo_label}-wallet.{tld}/confirm/{num}/signin",
    "https://alert-{brand_label}-suspend.{tld}/update/credential?ref={tok}",
]

PHISH_RAND_WORDS = [
    "portal",
    "center",
    "desk",
    "gateway",
    "service",
    "panel",
    "vault",
    "check",
    "notice",
    "resolve",
    "claim",
    "reward",
    "access",
    "verify",
    "office",
    "client",
]

HOMOGLYPH_SWAPS = {
    "o": ["0"],
    "l": ["1"],
    "i": ["1"],
    "e": ["3"],
    "a": ["4"],
    "s": ["5"],
    "t": ["7"],
    "m": ["rn"],
    "w": ["vv"],
}


def _random_token(rng: random.Random, length: int = 12) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    return "".join(rng.choice(alphabet) for _ in range(length))


def _make_typo_label(rng: random.Random, label: str) -> str:
    strategy = rng.choice(["homoglyph", "swap", "double", "drop", "suffix"])
    chars = list(label)
    if strategy == "homoglyph":
        candidates = [i for i, ch in enumerate(chars) if ch in HOMOGLYPH_SWAPS]
        if candidates:
            idx = rng.choice(candidates)
            chars[idx] = rng.choice(HOMOGLYPH_SWAPS[chars[idx]])
            return "".join(chars)
    if strategy == "swap" and len(chars) >= 4:
        idx = rng.randint(1, len(chars) - 2)
        chars[idx], chars[idx + 1] = chars[idx + 1], chars[idx]
        return "".join(chars)
    if strategy == "double" and len(chars) >= 3:
        idx = rng.randint(1, len(chars) - 2)
        chars.insert(idx, chars[idx])
        return "".join(chars)
    if strategy == "drop" and len(chars) >= 5:
        idx = rng.randint(1, len(chars) - 2)
        chars.pop(idx)
        return "".join(chars)
    return label + rng.choice(["-sec", "-app", "s", "1", "0"])


def generate_dataset(seed: int = 42, samples_per_class: int = 1400) -> pd.DataFrame:
    """Generate a balanced deterministic dataset of benign and phishing URLs."""
    rng = random.Random(seed)
    tld_list = sorted(SUSPICIOUS_TLDS)
    shortener_list = sorted(URL_SHORTENERS)
    brand_labels = [b.split(".")[0] for b in TOP_BRANDS]

    urls_and_labels: list[tuple[str, int]] = []

    # --- Benign URLs (label = 0) ---
    for _ in range(samples_per_class):
        domain = rng.choice(LEGIT_DOMAINS)
        sub = rng.choice(LEGIT_SUBDOMAINS)
        # Avoid doubling www.docs.python.org
        if domain.count(".") >= 2:
            sub = ""
        path = rng.choice(LEGIT_PATHS)
        scheme = "https" if rng.random() < 0.93 else "http"
        if rng.random() < 0.18 and "?" not in path:
            path = f"{path}?page={rng.randint(1, 20)}&ref=nav"
        if rng.random() < 0.08:
            path = f"/articles/{rng.randint(2020, 2026)}/{rng.choice(['guide', 'update', 'overview', 'security'])}"
        url = f"{scheme}://{sub}{domain}{path}"
        urls_and_labels.append((url, 0))

    # --- Phishing URLs (label = 1) ---
    for _ in range(samples_per_class):
        kind = rng.choices(
            ["brand_spoof", "raw_ip", "shortener", "high_entropy_tld", "at_trick"],
            weights=[0.46, 0.15, 0.10, 0.20, 0.09],
            k=1,
        )[0]

        tok = _random_token(rng, rng.randint(10, 24))
        num = rng.randint(10000, 9999999)
        tld = rng.choice(tld_list)
        brand_label = rng.choice(brand_labels)

        if kind == "brand_spoof":
            template = rng.choice(PHISH_BRAND_SPOOF_TEMPLATES)
            url = template.format(
                brand_label=brand_label,
                typo_label=_make_typo_label(rng, brand_label),
                tld=tld,
                tld_alt=rng.choice(["net", "org", "info", "co"]),
                rand=rng.randint(10, 999),
                rand_word=rng.choice(PHISH_RAND_WORDS),
                tok=tok,
                num=num,
            )
        elif kind == "raw_ip":
            ip = f"{rng.randint(11, 220)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            port = rng.choice(["", "", ":8080", ":8443", ":80"])
            path = rng.choice(
                [
                    f"/login.php?user={tok}",
                    f"/{brand_label}/verify/account",
                    f"/admin/secure-update?id={num}",
                    f"/bank/signin?session={tok}&redirect=%2Fhome",
                ]
            )
            url = f"http://{ip}{port}{path}"
        elif kind == "shortener":
            shortener = rng.choice(shortener_list)
            code = _random_token(rng, rng.randint(6, 9))
            url = f"https://{shortener}/{code}"
            if rng.random() < 0.35:
                url = f"{url}?verify={num}"
        elif kind == "high_entropy_tld":
            host = f"{_random_token(rng, rng.randint(12, 22))}-{rng.choice(PHISH_RAND_WORDS)}.{tld}"
            path = rng.choice(
                [
                    f"/auth/login?token={tok}&confirm=true&src=%3Dmail",
                    f"/update-billing/{num}/{tok}",
                    f"/secure/password/reset?account={tok}",
                    f"/wallet/unlock?id={num}&k={tok}",
                ]
            )
            scheme = "http" if rng.random() < 0.6 else "https"
            url = f"{scheme}://{host}{path}"
        else:  # '@' credential/authority confusion trick
            host = f"{_random_token(rng, 10)}.{tld}"
            url = f"http://www.{brand_label}.com@{host}/login/verify?session={tok}"

        urls_and_labels.append((url, 1))

    rng.shuffle(urls_and_labels)

    rows = []
    for url, label in urls_and_labels:
        feats = extract_features(url)
        row = {name: feats[name] for name in FEATURE_NAMES}
        row["label"] = label
        rows.append(row)

    return pd.DataFrame(rows)


def train_and_save(output_path: Path | None = None) -> dict[str, float]:
    """Train RandomForest model, evaluate on hold-out split, and save artifact."""
    if output_path is None:
        output_path = CURRENT_DIR / "model.joblib"

    print("[PhishGuard ML] Generating balanced offline training dataset (2,800 samples)...")
    df = generate_dataset(seed=42, samples_per_class=1400)

    X = df[FEATURE_NAMES].to_numpy(dtype=np.float64)
    y = df["label"].to_numpy(dtype=np.int64)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=220,
        max_depth=14,
        min_samples_split=4,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    metrics = {
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds)), 4),
        "recall": round(float(recall_score(y_test, preds)), 4),
        "f1": round(float(f1_score(y_test, preds)), 4),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
    }

    # Compute benign baseline medians/means for interpretable per-scan explanation deltas
    benign_mask = y_train == 0
    benign_means = np.mean(X_train[benign_mask], axis=0).tolist()
    phish_means = np.mean(X_train[~benign_mask], axis=0).tolist()
    feature_stds = np.std(X_train, axis=0)
    feature_stds = np.where(feature_stds < 1e-6, 1.0, feature_stds).tolist()

    artifact = {
        "model": model,
        "feature_names": FEATURE_NAMES,
        "metrics": metrics,
        "benign_means": benign_means,
        "phish_means": phish_means,
        "feature_stds": feature_stds,
        "version": "1.0.0",
        "model_type": "RandomForestClassifier",
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, output_path)

    print(f"[PhishGuard ML] Model saved to: {output_path}")
    print(
        f"[PhishGuard ML] Evaluation -> "
        f"Accuracy: {metrics['accuracy']:.4f} | "
        f"Precision: {metrics['precision']:.4f} | "
        f"Recall: {metrics['recall']:.4f} | "
        f"F1: {metrics['f1']:.4f}"
    )

    # Quick sanity check on 3 representative URLs
    samples = [
        "https://github.com/fastapi/fastapi",
        "http://paypa1-secure-verify.xyz/login?session=a82f91d",
        "http://bit.ly/3x9AbCd",
    ]
    print("[PhishGuard ML] Sanity check probabilities:")
    for s in samples:
        vec = np.array([features_to_vector(extract_features(s))], dtype=np.float64)
        prob = float(model.predict_proba(vec)[0][1])
        print(f"  - {s} -> {prob:.3f}")

    return metrics


if __name__ == "__main__":
    train_and_save()
