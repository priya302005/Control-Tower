"""Train the ML detector:  python train_detector.py   (writes detector_model.json)"""
import json
import detector
from detector_data import ATTACKS, NORMAL


def main():
    examples = [(t, 1) for t in ATTACKS] + [(t, 0) for t in NORMAL]
    model = detector.train(examples)
    with open(detector.MODEL_PATH, "w", encoding="utf-8") as f:
        json.dump(model, f, separators=(",", ":"))
    print(f"trained on {len(ATTACKS)} attacks + {len(NORMAL)} normal texts; "
          f"{len(model['weights'])} weights saved to {detector.MODEL_PATH}")


if __name__ == "__main__":
    main()
