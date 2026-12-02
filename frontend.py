"""Owner-authenticated Streamlit dashboard (themed to match the CyberShield design)."""
import os
import base64
import html
import time
from datetime import date, datetime, timedelta

import pandas as pd
import requests
import streamlit as st

from config import dashboard_backend_url

st.set_page_config(page_title='CyberShield', page_icon='🛡️', layout='wide',
                   initial_sidebar_state='expanded')
BACKEND = dashboard_backend_url()

# ----------------------------------------------------------------------------
# Theme / CSS
# ----------------------------------------------------------------------------
NAVY = '#0F2747'
CSS = """
<style>
#MainMenu, footer, header [data-testid="stToolbar"] {visibility: hidden;}
.block-container {padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1280px;}

/* ---- sidebar ---- */
section[data-testid="stSidebar"] > div {background-color: #0F2747;}
section[data-testid="stSidebar"] * {color: #E7EEF7 !important;}
.cs-brand {display:flex; align-items:center; gap:.5rem; font-size:1.35rem; font-weight:800;
           color:#fff !important; padding:.2rem .2rem 1rem .2rem;}
.cs-brand .dot {font-size:1.5rem;}
section[data-testid="stSidebar"] div[role="radiogroup"] {gap:2px;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label {
  display:flex; align-items:center; padding:9px 14px; border-radius:8px; margin:1px 0; cursor:pointer;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:hover {background:#1B365D;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {background:#1B365D;}
section[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child {display:none;}
section[data-testid="stSidebar"] div[role="radiogroup"] label p {font-size:0.98rem; font-weight:500;}
section[data-testid="stSidebar"] .stButton>button {background:#1B365D; color:#fff !important;
  border:1px solid #2b4a74; width:100%;}

/* ---- headings ---- */
.cs-h1 {font-size:1.9rem; font-weight:800; color:#13223D; margin:0 0 .1rem 0;}
.cs-sub {color:#5B6B82; font-size:.98rem; margin:0 0 1.1rem 0;}

/* ---- KPI cards ---- */
.kpi-row {display:flex; gap:16px; flex-wrap:wrap; margin-bottom:1.3rem;}
.kpi {flex:1; min-width:180px; background:#fff; border:1px solid #E4EBF3; border-radius:12px;
      padding:16px 18px; position:relative; overflow:hidden;}
.kpi::before {content:""; position:absolute; left:0; top:0; bottom:0; width:6px; background:var(--c);}
.kpi .v {font-size:2.2rem; font-weight:800; color:var(--c); line-height:1.1;}
.kpi .l {font-size:.9rem; color:#5B6B82; margin-top:.2rem;}

/* ---- pills ---- */
.pill {display:inline-block; padding:3px 12px; border-radius:11px; font-size:.72rem; font-weight:700;
       color:#fff; letter-spacing:.3px;}
.pill-high{background:#E63946;} .pill-medium{background:#F4A261;} .pill-info{background:#6B7A90;}
.pill-new{background:#2D6FD2;} .pill-reviewed{background:#2EA06E;} .pill-false_positive{background:#9AA5B5;}

/* ---- tables ---- */
table.cs {width:100%; border-collapse:collapse; font-size:.9rem;}
table.cs th {text-align:left; color:#8A94A6; font-size:.72rem; font-weight:700; letter-spacing:.4px;
  padding:8px 10px; background:#EEF3F8; border-bottom:1px solid #E4EBF3;}
table.cs td {padding:11px 10px; border-bottom:1px solid #EEF2F7; color:#1B2A44; vertical-align:middle;}
table.cs tr:nth-child(even) td {background:#F8FAFC;}
.mono {font-family:Consolas,monospace; color:#2D6FD2;}

/* ---- banners / cards ---- */
.banner {border-radius:10px; padding:14px 18px; margin:.3rem 0 1rem 0; display:flex;
  align-items:center; gap:14px; font-weight:600;}
.banner-high {background:#FBECEC; color:#B5352C;}
.banner-ok {background:#EAF6F2; color:#1B6B52;}
.banner-info {background:#EAF2FB; color:#1F4E8A;}
.ind {background:#fff; border:1px solid #E4EBF3; border-radius:8px; padding:11px 14px; margin:7px 0;
  display:flex; align-items:center; gap:12px; color:#16233F; font-size:.95rem;}
.ind .d {width:10px; height:10px; border-radius:50%; flex:none;}
.scorecard {background:#F4F7FB; border-radius:14px; padding:22px; text-align:center;}
.scorecard .big {font-size:4rem; font-weight:800; line-height:1;}
.msgbox {background:#F4F7FB; border-radius:10px; padding:14px 18px; margin-bottom:.5rem;}
.sectlabel {font-size:.95rem; font-weight:700; color:#13223D; margin:1.1rem 0 .4rem 0;}
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)

SEV = {'high': '#E63946', 'medium': '#F4A261', 'info': '#6B7A90'}
SRC = {'gmail': 'Gmail', 'manual': 'Manual', 'eml': '.eml', 'desktop': 'Desktop'}


def pill(value):
    v = (value or 'info').lower()
    return f'<span class="pill pill-{v}">{html.escape(str(value)).upper()}</span>'


def esc(x):
    return html.escape(str(x))


def short_time(ts):
    try:
        return datetime.fromisoformat(ts).strftime('%Y-%m-%d %H:%M')
    except (ValueError, TypeError):
        return esc(ts)


# ----------------------------------------------------------------------------
# API helper
# ----------------------------------------------------------------------------
def api(method, path, key=None, raw=False, **kwargs):
    try:
        response = requests.request(method, BACKEND + path,
                                    headers={'X-API-Key': key or st.session_state.get('owner_key', '')},
                                    timeout=(5, 30), **kwargs)
        if response.status_code == 401:
            st.session_state.pop('owner_key', None)
            st.error('Authentication failed. Sign in with the owner access key.')
            return None
        if not response.ok:
            try:
                detail = response.json().get('detail', 'Request failed')
            except ValueError:
                detail = 'Request failed'
            st.error(f'Backend returned {response.status_code}: {detail}')
            return None
        return response.content if raw else response.json()
    except (requests.RequestException, ValueError):
        st.error('The backend could not complete this request. Check its status and your connection.')
        return None


def logout():
    for key in list(st.session_state):
        del st.session_state[key]


# ----------------------------------------------------------------------------
# Login
# ----------------------------------------------------------------------------
if st.session_state.get('owner_key') and time.monotonic() - st.session_state.get('last_active', 0) > 1800:
    logout()

if not st.session_state.get('owner_key'):
    st.markdown('<div class="cs-h1">🛡️ CyberShield</div>'
                '<div class="cs-sub">Email indicators, desktop activity, and practical security awareness for a single owner.</div>',
                unsafe_allow_html=True)
    st.subheader('Owner sign-in')
    st.write('Enter the owner access key from your local configuration. The agent key cannot open this dashboard.')
    with st.expander('Where do I get my access key?'):
        st.write('This installation has one owner and does not have email/password signup. Open the project’s .env file '
                 'on your computer and copy the value of CYBERSHIELD_API_KEY (including any leading characters). Keep this key private.')
    with st.form('login'):
        key = st.text_input('Owner access key', type='password')
        if st.form_submit_button('Sign in'):
            if api('GET', '/status', key=key):
                st.session_state.owner_key = key
                st.session_state.last_active = time.monotonic()
                st.rerun()
    st.stop()

st.session_state.last_active = time.monotonic()

# ----------------------------------------------------------------------------
# Sidebar
# ----------------------------------------------------------------------------
with st.sidebar:
    st.markdown('<div class="cs-brand"><span class="dot">🛡️</span> CyberShield</div>', unsafe_allow_html=True)
    page = st.radio('Navigate', ['Dashboard', 'Email Scan', 'Desktop Alerts', 'Risk Assessment',
                                 'Logs & Reports', 'Settings'], label_visibility='collapsed')
    st.markdown('<div style="height:10px"></div>', unsafe_allow_html=True)
    notifications = st.checkbox('High-priority alert toasts', value=True)
    st.button('Refresh', on_click=lambda: None)
    if st.button('Sign out'):
        logout()
        st.rerun()
    st.markdown('<div style="position:fixed;bottom:14px;font-size:.8rem;color:#6B84A8;">'
                'Signed in as owner · v1.0</div>', unsafe_allow_html=True)

status = api('GET', '/status')
if status is None:
    st.stop()
if notifications and status['unreviewed_high'] and time.monotonic() - st.session_state.get('last_notification', -600) > 600:
    st.toast(f"{status['unreviewed_high']} high-priority alerts need review.", icon='⚠️')
    st.session_state.last_notification = time.monotonic()


def header(title, sub):
    st.markdown(f'<div class="cs-h1">{esc(title)}</div><div class="cs-sub">{esc(sub)}</div>', unsafe_allow_html=True)


def findings_table(rows, kind):
    """rows: list of dicts. kind 'email'|'desktop'|'mixed'."""
    body = ['<table class="cs"><tr><th>TIMESTAMP</th><th>SOURCE</th><th>INDICATOR / REASON</th>'
            '<th>SEVERITY</th><th>STATUS</th></tr>']
    for r in rows:
        src = SRC.get(r.get('source', ''), r.get('source', '') or '—')
        if r.get('_kind', kind) == 'desktop' or 'threat_type' in r:
            detail = r.get('details', '')
            detail = detail.split('\\')[-1] if '\\' in detail else detail
            indicator = detail[:70]
        else:
            indicator = r.get('subject') or (r.get('reasons') or ['—'])[0]
            indicator = str(indicator)[:70]
        body.append(
            f'<tr><td>{short_time(r.get("timestamp"))}</td><td>{esc(src)}</td>'
            f'<td>{esc(indicator)}</td><td>{pill(r.get("severity"))}</td>'
            f'<td>{pill(r.get("review_status","new"))}</td></tr>')
    body.append('</table>')
    st.markdown(''.join(body), unsafe_allow_html=True)


# ============================================================================
# DASHBOARD
# ============================================================================
if page == 'Dashboard':
    header('Security Overview',
           f"Single-owner dashboard · Gmail {'connected' if status['gmail']['connected'] else 'disconnected'} · "
           f"{len(status['agents'])} agent(s) · Model: {status['model'].split(';')[0]}")
    online = sum(1 for a in status['agents'] if a.get('online'))
    kpis = [('#2D6FD2', status['email_scans'], 'Email scans'),
            ('#E63946', status['unreviewed_high'], 'High-priority to review'),
            ('#F4A261', status['flagged_emails'], 'Flagged emails'),
            ('#0B8F86', f"{online}/{len(status['agents'])}" if status['agents'] else '0', 'Agents online')]
    cards = ''.join(f'<div class="kpi" style="--c:{c}"><div class="v">{v}</div><div class="l">{l}</div></div>'
                    for c, v, l in kpis)
    st.markdown(f'<div class="kpi-row">{cards}</div>', unsafe_allow_html=True)

    st.markdown('<div class="sectlabel">Desktop agents</div>', unsafe_allow_html=True)
    if status['agents']:
        for a in status['agents']:
            dot = '#2EA06E' if a.get('online') else '#B5352C'
            st.markdown(f'<div class="banner banner-ok"><span style="color:{dot};font-size:1.3rem;">●</span>'
                        f'<b>{esc(a["agent_id"])}</b> · {"online" if a.get("online") else "offline"} · '
                        f'{a.get("pending",0)} pending · last seen {short_time(a.get("timestamp"))}</div>',
                        unsafe_allow_html=True)
    else:
        st.info('No agent has checked in. Start the desktop agent on the computer you want to monitor.')

    st.markdown('<div class="sectlabel">Recent findings</div>', unsafe_allow_html=True)
    email = api('GET', '/logs/email', params={'limit': 6}) or {'items': []}
    desktop = api('GET', '/logs/desktop', params={'limit': 6}) or {'items': []}
    merged = [{**r, '_kind': 'email'} for r in email['items']] + [{**r, '_kind': 'desktop'} for r in desktop['items']]
    merged.sort(key=lambda r: r.get('timestamp', ''), reverse=True)
    if merged:
        findings_table(merged[:8], 'mixed')
    else:
        st.info('No findings yet. Scan an email or start the desktop agent. (Tip: run seed_demo.py to load examples.)')

# ============================================================================
# EMAIL SCAN
# ============================================================================
elif page == 'Email Scan':
    header('Email Threat Detection', 'Explainable scan of pasted text or an exported .eml message.')
    with st.form('scan'):
        text = st.text_area('Email content (paste subject and body)', height=200, max_chars=100000)
        if st.form_submit_button('Scan email'):
            if text.strip():
                result = api('POST', '/scan-email', json={'text': text})
                if result:
                    st.session_state.scan_result = result
            else:
                st.warning('Enter email content first.')
    with st.expander('Inspect an exported email (.eml)'):
        uploaded = st.file_uploader('Email file (maximum 700 KB)', type=['eml'])
        st.caption('Checks readable text, reply-address differences, and attachment filenames. '
                   'Attachment contents and sender signatures are not verified.')
        if st.button('Inspect email file'):
            if uploaded is None:
                st.warning('Choose an .eml file first.')
            elif uploaded.size > 700000:
                st.warning('Choose a file smaller than 700 KB.')
            else:
                result = api('POST', '/inspect-email-file',
                             json={'content_base64': base64.b64encode(uploaded.getvalue()).decode('ascii')})
                if result:
                    st.session_state.scan_result = result

    result = st.session_state.get('scan_result')
    if result:
        sev = result['severity']
        if 'attachments' in result:
            st.markdown(f'<div class="msgbox"><b>From:</b> {esc(result["sender"])} &nbsp;·&nbsp; '
                        f'<b>Reply-To:</b> {esc(result["reply_to"])}<br><b>Subject:</b> {esc(result["subject"])}</div>',
                        unsafe_allow_html=True)
        cls = 'banner-high' if sev == 'high' else ('banner-info' if sev == 'medium' else 'banner-ok')
        st.markdown(f'<div class="banner {cls}">{pill(sev)} <span>{esc(result["message"])}</span></div>',
                    unsafe_allow_html=True)
        if result['reasons']:
            st.markdown('<div class="sectlabel">Indicators (explainable reasons)</div>', unsafe_allow_html=True)
            for reason in result['reasons']:
                st.markdown(f'<div class="ind"><span class="d" style="background:{SEV.get(sev,"#6B7A90")}"></span>'
                            f'{esc(reason)}</div>', unsafe_allow_html=True)
        if 'attachments' in result and result['attachments']:
            st.dataframe(pd.DataFrame(result['attachments']), hide_index=True, use_container_width=True)
        if result['model_score'] is not None:
            st.caption(f"Model spam score: {result['model_score']:.2f}. Not a calibrated probability of phishing.")
        if result['links']:
            st.markdown('<div class="sectlabel">Extracted links (shown as text, never visited)</div>',
                        unsafe_allow_html=True)
            st.code('\n'.join(result['links']), language=None)
        st.caption('The result has been logged. Raw body retention: '
                   + ('enabled' if status['store_email_content'] else 'disabled'))

# ============================================================================
# DESKTOP ALERTS
# ============================================================================
elif page == 'Desktop Alerts':
    header('Desktop Threat Monitoring', 'Filename activity events reported by the local agent. Files are never opened or executed.')
    if status['agents']:
        for a in status['agents']:
            dot = '#2EA06E' if a.get('online') else '#B5352C'
            st.markdown(f'<div class="banner banner-ok"><span style="color:{dot};font-size:1.3rem;">●</span>'
                        f'<b>Agent {"online" if a.get("online") else "offline"}</b> · {esc(a["agent_id"])} · '
                        f'{a.get("pending",0)} pending · last seen {short_time(a.get("timestamp"))}</div>',
                        unsafe_allow_html=True)
    else:
        st.info('No agent has checked in yet. Run `.venv/Scripts/python.exe agent.py` on the machine to monitor.')
    data = api('GET', '/logs/desktop', params={'limit': 50})
    if data and data['items']:
        rows = ['<table class="cs"><tr><th>TIMESTAMP</th><th>EVENT</th><th>FILE / CONTENT REPORT</th>'
                '<th>SEVERITY</th><th>STATUS</th></tr>']
        for r in data['items']:
            detail = esc(r.get('details', '')[:800]).replace(chr(10), '<br>')
            rows.append(f'<tr><td>{short_time(r.get("timestamp"))}</td><td>{esc(r.get("threat_type",""))}</td>'
                        f'<td class="mono" style="white-space:normal;max-width:640px">{detail}</td>'
                        f'<td>{pill(r.get("severity"))}</td><td>{pill(r.get("review_status","new"))}</td></tr>')
        rows.append('</table>')
        st.markdown(''.join(rows), unsafe_allow_html=True)
    else:
        st.info('No desktop events recorded yet.')
    st.caption('Severity is based on filename rules (double extensions are high). Ordinary activity is not evidence of malware.')

# ============================================================================
# RISK ASSESSMENT  (assessment + quiz + history)
# ============================================================================
elif page == 'Risk Assessment':
    header('Cyber Risk Assessment & Awareness', 'Score your cyber hygiene, test awareness, and track progress.')
    tab1, tab2, tab3 = st.tabs(['Risk assessment', 'Awareness quiz', 'Progress history'])

    with tab1:
        questions = api('GET', '/risk/questions')
        if questions:
            with st.form('risk'):
                answers = {qid: st.radio(label, ['Yes', 'No'], index=None, key='risk_' + qid)
                           for qid, label in questions.items()}
                if st.form_submit_button('Calculate score'):
                    if any(v is None for v in answers.values()):
                        st.warning('Answer every question.')
                    else:
                        result = api('POST', '/calculate-risk', json={'answers': answers})
                        if result:
                            st.session_state.risk_result = result
            if st.session_state.get('risk_result'):
                r = st.session_state.risk_result
                colr = {'Low': '#2EA06E', 'Medium': '#F4A261', 'High': '#E63946'}.get(r['risk_level'], '#F4A261')
                c1, c2 = st.columns([1, 1.4])
                with c1:
                    st.markdown(f'<div class="scorecard"><div style="font-size:.85rem;color:#5B6B82;font-weight:700">'
                                f'CYBER-HYGIENE SCORE</div><div class="big" style="color:{colr}">{r["score"]}</div>'
                                f'<div style="color:#5B6B82">out of 100 · {esc(r["risk_level"])} risk</div></div>',
                                unsafe_allow_html=True)
                with c2:
                    st.markdown('<div class="sectlabel">Recommendations</div>', unsafe_allow_html=True)
                    if r['recommendations']:
                        for rec in r['recommendations']:
                            st.markdown(f'<div class="ind"><span class="d" style="background:#2EA06E"></span>{esc(rec)}</div>',
                                        unsafe_allow_html=True)
                    else:
                        st.success('No gaps reported — strong cyber hygiene.')

    with tab2:
        questions = api('GET', '/quiz')
        if questions:
            with st.form('quiz'):
                answers = {q['id']: st.radio(q['question'], range(len(q['options'])),
                                             format_func=lambda i, opts=q['options']: opts[i],
                                             index=None, key='quiz_' + q['id']) for q in questions}
                if st.form_submit_button('Grade quiz'):
                    if any(v is None for v in answers.values()):
                        st.warning('Answer every question.')
                    else:
                        result = api('POST', '/quiz', json={'answers': answers})
                        if result:
                            st.session_state.quiz_result = result
            if st.session_state.get('quiz_result'):
                res = st.session_state.quiz_result
                st.markdown(f'<div class="banner banner-ok">{pill("info").replace("INFO", "SCORE")} '
                            f'<b>{res["score"]} / {res["total"]} correct</b></div>', unsafe_allow_html=True)
                for fb in res['feedback']:
                    icon = '✓' if fb['correct'] else '✗'
                    col = '#2EA06E' if fb['correct'] else '#E63946'
                    st.markdown(f'<div class="ind"><span class="d" style="background:{col}"></span>'
                                f'<b>{icon}</b>&nbsp; {esc(fb["question"])}</div>', unsafe_allow_html=True)
                    st.caption(fb['explanation'])

    with tab3:
        for kind in ('risk', 'quiz'):
            st.markdown(f'<div class="sectlabel">{kind.title()} history</div>', unsafe_allow_html=True)
            history = api('GET', '/history/' + kind)
            if history:
                frame = pd.DataFrame(history)[['timestamp', 'score']].sort_values('timestamp')
                st.line_chart(frame.set_index('timestamp'))
            else:
                st.info('No completed attempts yet.')

# ============================================================================
# LOGS & REPORTS
# ============================================================================
elif page == 'Logs & Reports':
    header('Logs & Reporting', 'Filter, review, annotate and export unified findings.')
    kind = st.selectbox('Log type', ['email', 'desktop'])
    c1, c2, c3, c4 = st.columns(4)
    search = c1.text_input('Search', max_chars=200)
    severity = c2.selectbox('Severity', ['', 'info', 'medium', 'high'])
    review_status = c3.selectbox('Review status', ['', 'new', 'reviewed', 'false_positive'])
    source = c4.selectbox('Source', ['', 'manual', 'gmail', 'eml'] if kind == 'email' else ['', 'desktop'])
    query = {'search': search, 'severity': severity, 'review_status': review_status, 'source': source}
    if st.checkbox('Filter by date'):
        d1, d2 = st.columns(2)
        start = d1.date_input('From', date.today() - timedelta(days=30))
        end = d2.date_input('Through', date.today())
        query.update(since=start.isoformat(), until=end.isoformat())
    page_number = st.number_input('Page (50 records per page)', min_value=1, step=1)
    result = api('GET', '/logs/' + kind, params={**query, 'limit': 50, 'offset': (page_number - 1) * 50})
    if result:
        total = result['total']
        pages = max(1, (total + 49) // 50)
        if result['items']:
            rows = result['items']
            body = ['<table class="cs"><tr><th>ID</th><th>TIMESTAMP</th><th>'
                    + ('SUBJECT / SOURCE' if kind == 'email' else 'EVENT / FILE')
                    + '</th><th>SEVERITY</th><th>STATUS</th></tr>']
            for r in rows:
                if kind == 'email':
                    label = f'{esc(r.get("subject") or (r.get("reasons") or ["—"])[0])} · {SRC.get(r.get("source",""), r.get("source",""))}'
                else:
                    label = f'{esc(r.get("threat_type",""))} · <span class="mono">{esc((r.get("details","").split(chr(92))[-1])[:50])}</span>'
                body.append(f'<tr><td>{r["id"]}</td><td>{short_time(r.get("timestamp"))}</td><td>{label}</td>'
                            f'<td>{pill(r.get("severity"))}</td><td>{pill(r.get("review_status","new"))}</td></tr>')
            body.append('</table>')
            st.markdown(''.join(body), unsafe_allow_html=True)
            st.caption(f'Showing {len(rows)} of {total} findings · Page {page_number} of {pages} · '
                       'CSV cells escaped against formula injection.')

            selected = st.selectbox('Inspect / review record', [row['id'] for row in rows])
            entry = next(row for row in rows if row['id'] == selected)
            with st.expander('Record detail'):
                st.json(entry, expanded=False)
            with st.form(f'review_{kind}_{selected}'):
                new_status = st.selectbox('Set review status', ['new', 'reviewed', 'false_positive'],
                                          index=['new', 'reviewed', 'false_positive'].index(entry['review_status']))
                notes = st.text_area('Review notes', value=entry['notes'], max_chars=2000)
                if st.form_submit_button('Save review'):
                    if api('PATCH', f'/logs/{kind}/{selected}', json={'status': new_status, 'notes': notes}):
                        st.rerun()
            if st.checkbox('Permanently delete this record', key=f'delete_{kind}_{selected}'):
                if st.button('Delete selected record') and api('DELETE', f'/logs/{kind}/{selected}'):
                    st.rerun()
        else:
            st.info('No records on this page. Adjust filters or return to page 1.')
        if st.button('Prepare filtered CSV'):
            csv_data = api('GET', f'/logs/{kind}/export', params=query, raw=True)
            if csv_data is not None:
                st.download_button('⬇ Download CSV', csv_data, file_name=f'{kind}-logs.csv', mime='text/csv')

# ============================================================================
# SETTINGS  (retention + Gmail)
# ============================================================================
elif page == 'Settings':
    header('Settings', 'Data retention, Gmail connection and installation information.')
    st.markdown('<div class="sectlabel">Data & retention</div>', unsafe_allow_html=True)
    st.write('Retention period:', status['retention_days'], 'days')
    st.write('Store email bodies:', status['store_email_content'])
    st.caption('Configure retention and body storage in the backend environment, then restart it.')
    if st.checkbox('Apply the configured retention policy now') and st.button('Delete expired records'):
        result = api('POST', '/maintenance/retention')
        if result is not None:
            st.success(f"Removed {result['deleted']} expired records.")

    st.markdown('<div class="sectlabel">Gmail connection (read-only)</div>', unsafe_allow_html=True)
    gmail = status['gmail']
    st.write('Status:', 'Connected' if gmail['connected'] else 'Disconnected')
    st.write('Account:', gmail['account'] or 'Available after the first successful scan')
    st.write('Last successful scan:', gmail['last_success'] or 'None')
    st.write('Automatic scanning:',
             f"Every {status['scan_interval_seconds']} seconds" if status['scheduler_enabled'] else 'Disabled')
    if gmail['error']:
        st.warning(gmail['error'])
    if not gmail['configured']:
        st.info('Add your Google OAuth web-client credentials and configure the callback URL using the setup guide.')
    if st.button('Prepare Gmail connection', disabled=not gmail['configured']):
        res = api('POST', '/auth/gmail/start')
        if res:
            st.session_state.gmail_link = res['url']
    if st.session_state.get('gmail_link'):
        st.link_button('Continue to Google', st.session_state.gmail_link)
        st.caption('This private, single-use link expires in two minutes. Return here and refresh after authorization.')
    if st.button('Scan inbox now', disabled=not gmail['connected']):
        res = api('POST', '/gmail/scan')
        if res:
            st.info(res.get('message', str(res)))
    if st.checkbox('I want to disconnect Gmail') and st.button('Disconnect Gmail'):
        res = api('DELETE', '/auth/gmail')
        if res:
            st.session_state.pop('gmail_link', None)
            st.success(res['message'])
    st.info('This installation has one owner and one connected Gmail account. It provides awareness and indicators; '
            'it does not replace endpoint protection or an email security gateway.')
