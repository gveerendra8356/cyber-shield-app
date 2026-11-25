"""Create local configuration without overwriting existing credentials or data."""
import os
import secrets
from pathlib import Path


def main():
    root = Path(__file__).resolve().parent
    destination = root / '.env'
    if destination.exists():
        print('Existing .env preserved. Edit it locally if you need to change settings.')
        return
    content = (root / '.env.example').read_text(encoding='utf-8')
    content = content.replace('CYBERSHIELD_API_KEY=\n', 'CYBERSHIELD_API_KEY=' + secrets.token_urlsafe(48) + '\n')
    content = content.replace('CYBERSHIELD_AGENT_KEY=\n', 'CYBERSHIELD_AGENT_KEY=' + secrets.token_urlsafe(48) + '\n')
    with destination.open('x', encoding='utf-8') as output:
        os.chmod(destination, 0o600)
        output.write(content)
    print('Created private .env with distinct owner and agent keys. Keys were not printed.')
    print('Open .env locally to copy the owner key into the dashboard sign-in form.')


if __name__ == '__main__':
    main()
