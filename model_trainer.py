"""Train and evaluate an email-text model from an operator-supplied labeled CSV."""
import argparse
import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline


def train(dataset, output, overwrite=False):
    dataset, output = Path(dataset), Path(output)
    report_path = output.with_suffix('.metrics.json')
    if not overwrite and (output.exists() or report_path.exists()):
        raise ValueError('Output already exists. Choose a new path or explicitly use --overwrite.')
    frame = pd.read_csv(dataset, dtype=str, keep_default_na=False)
    if not {'text', 'label'} <= set(frame.columns):
        raise ValueError('CSV must have text and label columns; labels must be ham or spam (including phishing).')
    frame = frame[['text', 'label']].copy()
    frame['text'] = frame.text.str.strip()
    frame['label'] = frame.label.str.strip().str.lower()
    if (frame.text == '').any() or not set(frame.label) <= {'ham', 'spam'}:
        raise ValueError('Empty texts and labels other than ham/spam are not allowed.')
    frame['normalized'] = frame.text.str.lower().str.replace(r'\s+', ' ', regex=True)
    if frame.groupby('normalized').label.nunique().max() > 1:
        raise ValueError('Identical normalized texts have conflicting labels; resolve them before training.')
    frame = frame.drop_duplicates('normalized')
    if set(frame.label) != {'ham', 'spam'} or frame.label.value_counts().min() < 10:
        raise ValueError('Provide at least 10 distinct examples per class; meaningful evaluation needs far more.')
    train_x, test_x, train_y, test_y = train_test_split(frame.text, frame.label, test_size=0.25, random_state=42, stratify=frame.label)
    pipeline = Pipeline([('vectorizer', TfidfVectorizer(ngram_range=(1, 2), max_features=50000, sublinear_tf=True)),
                         ('classifier', LogisticRegression(max_iter=1000, class_weight='balanced', random_state=42))])
    pipeline.fit(train_x, train_y)
    probabilities = pipeline.predict_proba(test_x)[:, list(pipeline.classes_).index('spam')]
    predictions = ['spam' if p >= 0.8 else 'ham' for p in probabilities]
    report = {'dataset_sha256': hashlib.sha256(dataset.read_bytes()).hexdigest(), 'train_count': len(train_x),
              'test_count': len(test_x), 'unique_examples': len(frame), 'seed': 42, 'spam_threshold': 0.8,
              'classification_report': classification_report(test_y, predictions, output_dict=True, zero_division=0),
              'confusion_matrix_labels': ['ham', 'spam'],
              'confusion_matrix': confusion_matrix(test_y, predictions, labels=['ham', 'spam']).tolist(),
              'limitations': 'Random held-out text evaluation only. Check campaign/time leakage and evaluate on independent real email before operational use.'}
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, output)
    report_path.write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dataset', required=True, type=Path, help='CSV with text,label columns from licensed, consented email data')
    parser.add_argument('--output', type=Path, default=Path('data/email_model.pkl'))
    parser.add_argument('--overwrite', action='store_true')
    args = parser.parse_args()
    try:
        report = train(args.dataset, args.output, args.overwrite)
    except (ValueError, OSError) as error:
        parser.exit(1, str(error) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
