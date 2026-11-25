from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pandas as pd
import pytest
import requests

from agent import DeliveryQueue, ThreatDetectionEventHandler, classify_path
from detection import Detector
from model_trainer import train


def test_filename_rules():
    assert classify_path('notes.txt')['severity'] == 'info'
    assert classify_path('script.ps1')['severity'] == 'medium'
    assert classify_path('invoice.pdf.exe')['severity'] == 'high'
    assert classify_path('folder.exe', True)['severity'] == 'info'


def test_durable_delivery_preserves_failed_events(tmp_path):
    path = tmp_path / 'queue.db'
    queue = DeliveryQueue(path)
    queue.add({'event_id': str(uuid4()), 'details': 'test'})
    session = Mock()
    session.post.return_value.raise_for_status.side_effect = requests.HTTPError('503')
    with pytest.raises(requests.HTTPError):
        queue.drain(session, 'http://localhost', 'key')
    recovered = DeliveryQueue(path)
    assert recovered.count() == 1
    session.post.return_value.raise_for_status.side_effect = None
    assert recovered.drain(session, 'http://localhost', 'key') == 1
    assert recovered.count() == 0


def test_agent_exclusions_debounce_and_capacity(tmp_path):
    queue = DeliveryQueue(tmp_path / 'data' / 'queue.db', maximum=1)
    handler = ThreatDetectionEventHandler(queue, 'test', ['*.tmp'], tmp_path / 'data')
    handler.record(str(tmp_path / 'a.tmp'), False, 'created')
    handler.record(str(tmp_path / 'data' / 'queue.db'), False, 'modified')
    assert queue.count() == 0
    handler.record(str(tmp_path / 'invoice.pdf.exe'), False, 'created')
    handler.record(str(tmp_path / 'invoice.pdf.exe'), False, 'created')
    assert queue.count() == 1
    with pytest.raises(RuntimeError, match='full'):
        queue.add({})


def test_detector_fallback_and_indicator_explanations(tmp_path):
    detector = Detector(tmp_path / 'missing.pkl', enabled=True)
    assert detector.model is None
    assert detector.scan('Meeting tomorrow')['prediction'] == 'no_indicators'
    result = detector.scan('Urgent verify your account at http://127.0.0.1/login')
    assert result['severity'] == 'high' and len(result['reasons']) >= 2
    assert 'not establish' in detector.scan('Hello')['message']


def test_training_held_out_report_and_loading(tmp_path):
    # Synthetic fixtures exercise the pipeline; they do not establish phishing accuracy.
    dataset = tmp_path / 'emails.csv'
    pd.DataFrame([{'text': f'Team meeting agenda project update number {i}', 'label': 'ham'} for i in range(20)] +
                 [{'text': f'Urgent prize account password verify claim number {i}', 'label': 'spam'} for i in range(20)]).to_csv(dataset, index=False)
    output = tmp_path / 'model.pkl'
    report = train(dataset, output)
    assert report['train_count'] == 30 and report['test_count'] == 10
    assert 'precision' in report['classification_report']['spam']
    assert output.with_suffix('.metrics.json').exists()
    detector = Detector(output, enabled=True)
    assert detector.model is not None
    assert detector.scan('Team meeting')['model_score'] is not None
    with pytest.raises(ValueError, match='already exists'):
        train(dataset, output)


def test_training_rejects_conflicting_labels(tmp_path):
    dataset = tmp_path / 'bad.csv'
    dataset.write_text('text,label\nSame text,ham\nsame TEXT,spam\n')
    with pytest.raises(ValueError, match='conflicting'):
        train(dataset, tmp_path / 'model.pkl')
