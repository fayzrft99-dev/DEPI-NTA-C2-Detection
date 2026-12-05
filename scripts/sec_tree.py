"""Process tree and service/task events from the flattened Security.csv (collect_victim.ps1 output).
Usage: python -I sec_tree.py <Security.csv> [out.csv]
Times are the victim clock (PST)."""
import csv, json, os, sys

NOISE = ('svchost.exe', 'conhost.exe', 'backgroundtaskhost', 'runtimebroker', 'wmiprvse', 'dllhost.exe', 'searchprotocolhost',
         'searchfilterhost', 'splunk', 'mpcmdrun', 'smartscreen', 'taskhostw', 'compattelrunner', 'sppsvc', 'mousocoreworker',
         'tiworker', 'trustedinstaller', 'msedge', 'wermgr', 'audiodg', 'sgrmbroker', 'wireshark', 'dumpcap', 'tshark', 'usoclient',
         'consent.exe', 'sihclient', 'vssvc', 'systemsettings', 'shellexperiencehost', 'startmenuexperiencehost', 'searchapp',
         'textinputhost', 'hxtsr', 'ctfmon', 'smss')
rows = sorted(csv.DictReader(open(sys.argv[1], encoding='utf-8-sig')), key=lambda r: (r['TimeCreated'], int(r['RecordId'])))
out = []
for r in rows:
    d = json.loads(r['Data'] or '{}'); e = r['EventID']
    if e == '4688':
        np_ = d.get('NewProcessName', '')
        if any(n in np_.lower() for n in NOISE):
            continue
        out.append(dict(time=r['TimeCreated'], event=e, record=r['RecordId'], pid=int(d.get('NewProcessId', '0'), 16),
                        ppid=int(d.get('ProcessId', '0'), 16), parent=os.path.basename(d.get('ParentProcessName', '')),
                        image=np_, cmd=(d.get('CommandLine') or ''), integrity=d.get('MandatoryLabel', ''), user=d.get('SubjectUserName', ''),
                        token=d.get('TokenElevationType', '')))
    elif e in ('4697', '4698', '4702', '4699'):
        if e == '4702' and 'WindowsRar' not in r['Data']:
            continue
        out.append(dict(time=r['TimeCreated'], event=e, record=r['RecordId'], image=d.get('ServiceName') or d.get('TaskName'),
                        cmd=(d.get('ServiceFileName') or d.get('TaskContent') or '')[:600], user=d.get('SubjectUserName', '')))
for o in out:
    print(o['time'][11:23], o['event'], o.get('pid', ''), '<-', o.get('ppid', ''), o.get('parent', ''), '|', os.path.basename(o['image'] or ''),
          '|', o['cmd'][:260].replace('\n', ' '), '|', (o.get('integrity') or '')[-8:], o.get('user', ''))
if len(sys.argv) > 2:
    with open(sys.argv[2], 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=['time', 'event', 'record', 'pid', 'ppid', 'parent', 'image', 'cmd', 'integrity', 'user', 'token'])
        w.writeheader(); w.writerows(out)
