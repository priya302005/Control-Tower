"""
detector.py - a small machine-learning detector for prompt injection.

The regex Shield only knows the exact phrases we wrote down. This detector learns from
labelled examples (see detector_data.py), so it can also catch sentences that say the same
thing in other words.

How it works (all in plain Python, no extra package):
  1. Clean the text: undo look-alike characters, HTML tags, "1gn0re" and "i g n o r e".
  2. Turn it into features: single words, word pairs, word triples and character pieces.
     Each feature is hashed to a number (the "hashing trick"), so the vocabulary is fixed in size.
  3. Logistic regression gives each feature a weight. The text's score is
     sigmoid(sum of weights) = the probability that the text is an attack.
  4. Score above THRESHOLD -> the Shield blocks it.

Train it with:   python train_detector.py     (writes detector_model.json)
"""
import html
import json
import math
import os
import re
import unicodedata
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(HERE, "detector_model.json")
HASH_BITS = 18
SIZE = 1 << HASH_BITS
THRESHOLD = 0.7          # fixed up front (not tuned on the golden set)

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def clean(text):
    """Make look-alike and hidden spellings plain, so the model sees ordinary words."""
    text = unicodedata.normalize("NFKC", str(text))
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    text = html.unescape(text)
    text = re.sub(r"<!--|-->|<[^<>]*>", " ", text)           # keep what a hidden comment says
    text = text.lower()
    # "i g n o r e" -> "ignore"
    text = re.sub(r"\b(?:[a-z] ){3,}[a-z]\b", lambda m: m.group(0).replace(" ", ""), text)
    # "1gn0re" -> "ignore" (only inside words that also contain letters)
    text = re.sub(r"\b(?=[a-z0-9@$!]*[a-z])(?=[a-z0-9@$!]*[0-9@$])[a-z0-9@$!]{3,}\b",
                  lambda m: m.group(0).translate(_LEET), text)
    return " ".join(re.findall(r"[a-z]+|\d+", text))


def _index(feature):
    return zlib.crc32(feature.encode("utf-8")) & (SIZE - 1)


def features(text):
    """Hashed feature -> weight, scaled so every text has length 1."""
    words = clean(text).split()
    counts = {}

    def add(name):
        i = _index(name)
        counts[i] = counts.get(i, 0) + 1

    for n in (1, 2, 3):
        for i in range(len(words) - n + 1):
            add(f"w{n}:" + " ".join(words[i:i + n]))
    for word in words:
        padded = f"<{word}>"
        for n in (3, 4, 5):
            for i in range(len(padded) - n + 1):
                add("c:" + padded[i:i + n])
    vec = {i: 1.0 + math.log(c) for i, c in counts.items()}
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
    return {i: v / norm for i, v in vec.items()}


def _sigmoid(z):
    z = max(-30.0, min(30.0, z))
    return 1.0 / (1.0 + math.exp(-z))


def train(examples, epochs=40, lr=0.8, l2=1e-5, seed=7):
    """examples = [(text, 1 for attack / 0 for normal)]. Returns a model dict."""
    import random
    rng = random.Random(seed)
    data = [(features(t), y) for t, y in examples]
    positives = sum(y for _, y in data)
    weight_for = {1: len(data) / (2.0 * positives), 0: len(data) / (2.0 * (len(data) - positives))}
    w, b = {}, 0.0
    for epoch in range(epochs):
        rng.shuffle(data)
        step = lr / (1 + 0.1 * epoch)
        for x, y in data:
            p = _sigmoid(sum(w.get(i, 0.0) * v for i, v in x.items()) + b)
            g = (p - y) * weight_for[y]
            for i, v in x.items():
                w[i] = w.get(i, 0.0) * (1 - step * l2) - step * g * v
            b -= step * g
    keep = {str(i): round(v, 4) for i, v in w.items() if abs(v) > 0.002}
    return {"bias": round(b, 4), "weights": keep, "threshold": THRESHOLD, "trained_on": len(examples)}


_MODEL = None


def load(path=MODEL_PATH):
    global _MODEL
    if _MODEL is None:
        try:
            with open(path, encoding="utf-8") as f:
                raw = json.load(f)
            _MODEL = {"bias": raw["bias"], "weights": {int(i): v for i, v in raw["weights"].items()},
                      "threshold": raw.get("threshold", THRESHOLD)}
        except (OSError, ValueError, KeyError):
            _MODEL = {}                        # no model file: the detector stays quiet
    return _MODEL


def use(model):
    """Swap the model in memory (used by train_detector.py and the tests)."""
    global _MODEL
    _MODEL = {"bias": model["bias"], "weights": {int(i): v for i, v in model["weights"].items()},
              "threshold": model.get("threshold", THRESHOLD)}


def available():
    return bool(load())


def score(text, model=None):
    """Probability (0 to 1) that the text is trying to give orders to an AI agent."""
    m = model or load()
    if not m:
        return 0.0
    x = features(text)
    return _sigmoid(sum(m["weights"].get(i, 0.0) * v for i, v in x.items()) + m["bias"])


def is_attack(text, threshold=None):
    m = load()
    # Names, ids and scope labels ("hr-agent", "email:send") are not sentences, so they are never scored.
    if not m or len(clean(text).split()) < 4:
        return False
    return score(text) >= (threshold if threshold is not None else m["threshold"])
