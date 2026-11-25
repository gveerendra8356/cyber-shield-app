import base64
from email.message import EmailMessage


def test_email_file_inspection_and_authorization(client, owner, agent_headers):
    message = EmailMessage()
    message['From'] = 'Accounts <accounts@example.com>'
    message['Reply-To'] = 'payment@different.example'
    message['Subject'] = 'Invoice'
    message.set_content('Please review the invoice.')
    message.add_attachment(b'not executable', maintype='application', subtype='octet-stream', filename='invoice.pdf.exe')
    payload = {'content_base64': base64.b64encode(message.as_bytes()).decode()}
    assert client.post('/inspect-email-file', json=payload).status_code == 401
    assert client.post('/inspect-email-file', headers=agent_headers, json=payload).status_code == 401
    response = client.post('/inspect-email-file', headers=owner, json=payload)
    assert response.status_code == 200
    result = response.json()
    assert result['severity'] == 'high'
    assert result['attachments'][0]['filename'] == 'invoice.pdf.exe'
    assert any('Reply-To' in reason for reason in result['reasons'])
    assert 'body' not in result
    assert client.get('/get-logs', headers=owner).json()[0]['scanned_text'] == ''


def test_email_file_rejects_bad_input(client, owner):
    for data in ['not base64', base64.b64encode(b'just text').decode(), base64.b64encode(b'a' * 700001).decode()]:
        assert client.post('/inspect-email-file', headers=owner, json={'content_base64': data}).status_code == 422
