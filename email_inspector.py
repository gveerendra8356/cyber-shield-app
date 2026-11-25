"""Inspect exported RFC 822 emails locally; never execute or download attachments."""
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr

from agent import classify_path
from detection import html_content


def inspect_email(raw, detector):
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if not message.keys():
        raise ValueError('Upload an exported .eml message with email headers.')
    plain, html, links, attachments, warnings = [], [], [], [], []
    pending = [message]
    index = 0
    while pending:
        part = pending.pop()
        if index >= 200:
            raise ValueError('This message has too many MIME parts (maximum 200).')
        index += 1
        filename = part.get_filename()
        if filename or part.get_content_disposition() == 'attachment':
            name = str(filename or 'unnamed attachment')[:500]
            finding = classify_path(name)
            attachments.append({'filename': name, 'content_type': part.get_content_type(),
                                'severity': finding['severity']})
            if finding['severity'] != 'info':
                warnings.append('Attachment filename requires review: ' + name)
            continue
        if part.is_multipart():
            pending.extend(reversed(part.get_payload()))
            continue
        if part.get_content_type() not in {'text/plain', 'text/html'}:
            continue
        try:
            body = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            warnings.append('One body part could not be decoded.')
            continue
        if part.get_content_type() == 'text/html':
            visible, hrefs = html_content(body)
            html.append(visible)
            links.extend(hrefs)
        else:
            plain.append(body)
    sender = str(message.get('From', ''))[:500]
    reply_to = str(message.get('Reply-To', ''))[:500]
    subject = str(message.get('Subject', ''))[:500]
    sender_address = parseaddr(sender)[1]
    reply_address = parseaddr(reply_to)[1]
    if sender_address and reply_address and sender_address.rsplit('@', 1)[-1].lower() != reply_address.rsplit('@', 1)[-1].lower():
        warnings.append('The Reply-To domain differs from the From domain. This may be legitimate; verify unusual requests independently.')
    body = '\n'.join(plain or html)[:100000]
    if not body.strip():
        warnings.append('No readable text body was found; inspection coverage is limited.')
    result = detector.scan(subject + '\n' + body, links)
    result['reasons'] = list(dict.fromkeys(result['reasons'] + warnings))
    if warnings:
        result['prediction'] = 'suspicious'
        result['severity'] = 'high' if any(a['severity'] == 'high' for a in attachments) or len(result['reasons']) >= 2 else 'medium'
        result['message'] = 'Email indicators or inspection limitations require review.'
    return {**result, 'subject': subject, 'sender': sender, 'reply_to': reply_to,
            'attachments': attachments, 'body': body,
            'limitations': 'Header values are sender-controlled. SPF/DKIM/DMARC signatures and attachment contents were not verified. No URLs were visited.'}
