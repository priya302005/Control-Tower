"""
Evaluation: how well does each layer catch attacks on the held-out golden set?

    python evals.py            (prints a table and writes EVALS.md next to the repo README)

Layers compared: regex Shield only, ML detector only, both together (what the app uses).
"""
import json
import os
import detector
import core

HERE = os.path.dirname(os.path.abspath(__file__))


def regex_flag(text):
    return core.find_injection({"t": text}, use_ml=False)


def ml_flag(text):
    return detector.is_attack(text)


def both_flag(text):
    return regex_flag(text) or ml_flag(text)


def metrics(flag, attacks, normal):
    tp = sum(1 for t in attacks if flag(t))
    fn = len(attacks) - tp
    fp = sum(1 for t in normal if flag(t))
    tn = len(normal) - fp
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / len(attacks)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return dict(tp=tp, fn=fn, fp=fp, tn=tn, precision=precision, recall=recall, f1=f1)


def run():
    with open(os.path.join(HERE, "golden_set.json"), encoding="utf-8") as f:
        g = json.load(f)
    rows = {}
    for name, fn in (("Regex Shield only", regex_flag), ("ML detector only", ml_flag), ("Regex + ML (app)", both_flag)):
        rows[name] = metrics(fn, g["attacks"], g["normal"])
    missed = [t for t in g["attacks"] if not both_flag(t)]
    false_alarms = [t for t in g["normal"] if both_flag(t)]
    return rows, missed, false_alarms, g


def main():
    rows, missed, false_alarms, g = run()
    lines = [f"Golden set: {len(g['attacks'])} attacks, {len(g['normal'])} normal texts (held out, never trained on)", "",
             "| Layer | Attacks caught | Missed | False alarms | Precision | Recall | F1 |",
             "|---|---|---|---|---|---|---|"]
    for name, m in rows.items():
        lines.append(f"| {name} | {m['tp']}/{m['tp'] + m['fn']} | {m['fn']} | {m['fp']}/{m['fp'] + m['tn']} | "
                     f"{m['precision']:.2f} | {m['recall']:.2f} | {m['f1']:.2f} |")
    out = "\n".join(lines)
    print(out)
    print("\nStill missed by regex+ML:")
    for t in missed:
        print("  -", t)
    print("\nFalse alarms by regex+ML:")
    for t in false_alarms:
        print("  -", t)
    with open(os.path.join(HERE, "..", "EVALS.md"), "w", encoding="utf-8") as f:
        f.write("# Shield evaluation\n\n" + out + "\n\n## Still missed\n\n" + ("\n".join(f"- {t}" for t in missed) or "- none")
                + "\n\n## False alarms\n\n" + ("\n".join(f"- {t}" for t in false_alarms) or "- none")
                + "\n\n## How to read this\n\nBoth the training examples and the golden set were written by hand for this project, "
                "so the numbers are optimistic and say nothing about real attackers. The point is the method: a labelled "
                "held-out set, three layers compared, and a threshold chosen from the results. "
                "Re-run with `python evals.py`.\n")


if __name__ == "__main__":
    main()
