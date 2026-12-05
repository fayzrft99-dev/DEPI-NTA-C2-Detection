"""Deep Splunk investigation: verify each of the 7 designed malware behaviours against the Splunk export of
the attack window (S-04, index=depi, 3 Dec 2026 10:30-11:00 PST, 61,270 events) and write one evidence CSV
per behaviour plus a summary JSON. Stdlib only. Run: python -I scripts/splunk_behaviours.py"""
import csv, collections, json, os
csv.field_size_limit(10**9)
ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), '..'))
SRC = os.path.join(ROOT, 'exports', 'splunk', 'S-04_attack_window_all_events.csv')
OUT = os.path.join(ROOT, 'exports', 'splunk', 'behaviours'); os.makedirs(OUT, exist_ok=True)
rows = list(csv.DictReader(open(SRC, encoding='utf-8')))
B = lambda p: (p or '').replace('/', '\\').split('\\')[-1]
mal = lambda s: 'WinRarUpdate' in (s or '') or 'WinRAR_Update' in (s or '')
t = lambda r: r['_time'][11:23]
src = lambda r: r['source'].split(':')[-1].replace('Microsoft-Windows-', '')[:28]

def dump(name, recs, cols):
    with open(os.path.join(OUT, name), 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f); w.writerow(cols); [w.writerow(x) for x in recs]
    return len(recs)

S = {}
# B1 Defender evasion
b1 = [(t(r), src(r), r['EventCode'], r['ProcessId'], B(r['Image']), B(r['ParentImage']), r['IntegrityLevel'], r['CommandLine'][:220])
      for r in rows if r['EventCode'] == '1' and 'Set-MpPreference' in r['CommandLine']]
b1d = [(t(r), src(r), r['EventCode'], '', '', '', '', (r.get('Message') or '')[:200].replace('\r', ' ').replace('\n', ' '))
       for r in rows if 'Defender' in r['source'] and r['EventCode'] == '5013']
S['B1'] = dict(ps_disable=len(b1), tamper_blocked=len(b1d), first=min(x[0] for x in b1), last=max(x[0] for x in b1d),
               parents=sorted(set(x[5] + '(' + x[3] + ')' for x in b1)))
dump('B1_defender_evasion.csv', sorted(b1 + b1d), ['time', 'log', 'eid', 'pid', 'image', 'parent', 'integrity', 'command_or_message'])

# B2 self-migration
procs = {r['ProcessId']: r for r in rows if r['EventCode'] == '1'}
exits = {r['ProcessId']: t(r) for r in rows if r['EventCode'] == '5'}
b2 = []
for r in rows:
    if r['EventCode'] == '1' and B(r['Image']) == 'WinRAR_Update_v7.01.exe':
        kids = [k for k in procs.values() if k['ParentProcessId'] == r['ProcessId']]
        copy = [k for k in kids if B(k['Image']) == 'WinRarUpdate.exe']
        dele = [k for k in kids if 'del ' in k['CommandLine']]
        b2.append((t(r), r['ProcessId'], r['IntegrityLevel'], r['Image'], copy[0]['ProcessId'] if copy else '', t(copy[0]) if copy else '',
                   t(dele[0]) if dele else '', exits.get(r['ProcessId'], ''), dele[0]['CommandLine'][:120] if dele else ''))
fc = [(t(r), r['ProcessId'], B(r['Image']), r['TargetFilename']) for r in rows if r['EventCode'] == '11' and r['TargetFilename'].endswith('WinRarUpdate.exe')]
S['B2'] = dict(instances=len(b2), migrated=sum(1 for x in b2 if x[4]), file_create=fc)
dump('B2_self_migration.csv', sorted(b2), ['start', 'pid', 'integrity', 'image', 'copy_pid', 'copy_start', 'del_cmd_start', 'original_exit', 'del_command'])

# B3 encryption / ransom note
b3 = [(t(r), r['ProcessId'], B(r['Image']), r['TargetFilename']) for r in rows if r['EventCode'] == '11' and mal(r['Image']) and 'Downloads' in r['TargetFilename']]
S['B3'] = dict(readme_creates=len(b3), sysmon11_locked=sum(1 for r in rows if r['EventCode'] == '11' and r['TargetFilename'].endswith('.locked')))
dump('B3_encryption_readme.csv', sorted(b3), ['time', 'pid', 'image', 'file'])

# B4 decoy
b4 = [(t(r), src(r), r['EventCode'], r['ProcessId'], B(r['Image']), r.get('ParentProcessId', ''), r['TargetFilename'] or r['CommandLine'][:120])
      for r in rows if ('winrar-x64-701' in (r['Image'] + r['TargetFilename'] + r['CommandLine'])) and r['EventCode'] in ('1', '11', '5')]
b4 += [(t(r), src(r), r['EventCode'], r['ProcessId'], B(r['Image']), r['ParentProcessId'], r['CommandLine'][:120])
       for r in rows if r['EventCode'] == '1' and 'uninstall.exe' in r['Image'].lower()]
S['B4'] = dict(events=len(b4))
dump('B4_decoy.csv', sorted(b4), ['time', 'log', 'eid', 'pid', 'image', 'ppid', 'detail'])

# B5 firewall
b5 = [(t(r), src(r), r['EventCode'], r['ProcessId'], B(r['ParentImage']), r['ParentProcessId'], r['CommandLine'][:200]) for r in rows if r['EventCode'] == '1' and 'netsh' in r['Image'].lower()]
b5 += [(t(r), src(r), r['EventCode'], '', '', '', (r.get('Message') or '')[:200].replace('\r', ' ').replace('\n', ' ')) for r in rows if r['EventCode'] == '2097']
S['B5'] = dict(netsh=sum(1 for x in b5 if x[2] == '1'), fw2097=sum(1 for x in b5 if x[2] == '2097'))
dump('B5_firewall.csv', sorted(b5), ['time', 'log', 'eid', 'pid', 'parent', 'ppid', 'command_or_message'])

# B6 persistence + getsystem
b6 = [(t(r), src(r), r['EventCode'], B(r['Image']), r['TargetObject'][-80:], r['Details'][:100]) for r in rows if r['EventCode'] == '13' and '\\Run\\' in r['TargetObject']]
b6 += [(t(r), src(r), r['EventCode'], B(r['Image']), r['ParentProcessId'], r['CommandLine'][:150]) for r in rows if r['EventCode'] == '1' and 'schtasks' in r['Image'].lower()]
b6 += [(t(r), src(r), r['EventCode'], r['Service_Name'] or 'task', r['Service_File_Name'][:80], '') for r in rows if r['EventCode'] in ('4698', '4697', '7045')]
b6 += [(t(r), src(r), r['EventCode'], B(r['Image']), r['User'], r['CommandLine'][:120]) for r in rows if r['EventCode'] == '1' and '\\\\.\\pipe\\' in r['CommandLine']]
S['B6'] = dict(run_key=sum(1 for x in b6 if x[2] == '13'), schtasks=sum(1 for x in b6 if x[2] == '1' and 'schtasks' in x[3].lower()),
               task_created=sum(1 for x in b6 if x[2] == '4698'), getsystem=[x for x in b6 if x[2] in ('7045', '4697')])
dump('B6_persistence_getsystem.csv', sorted(b6), ['time', 'log', 'eid', 'image_or_name', 'object', 'detail'])

# B7 memory injection / backdoor
c2 = [(t(r), 'Sysmon 3', B(r['Image']), r['ProcessId'], r['DestinationIp'] + ':' + r['DestinationPort']) for r in rows if r['EventCode'] == '3' and r['DestinationIp'] == '192.168.1.87' and mal(r['Image'])]
psbd = [(t(r), 'Sysmon 1', B(r['Image']), r['ProcessId'], 'parent ' + r['ParentProcessId'] + ': ' + r['CommandLine'][60:150]) for r in rows if r['EventCode'] == '1' and 'TCPClient' in r['CommandLine']]
loads = [(t(r), 'Sysmon 7', B(r['ImageLoaded']), r['ProcessId'], 'signed=' + r['Signed']) for r in rows if r['EventCode'] == '7' and 'WinRarUpdate' in r['Image']
         and any(k in r['ImageLoaded'].lower() for k in ('cryptsp', 'rsaenh', 'bcrypt.dll', 'wininet', 'winhttp', 'ws2_32', 'mswsock', 'netapi32', 'psapi'))]
unk = [r for r in rows if r['EventCode'] == '10' and 'WinRarUpdate' in r['SourceImage'] and 'UNKNOWN' in r['CallTrace']]
burst = collections.Counter((r['_time'][11:16], r['SourceProcessId']) for r in unk)
lsass = [(t(r), 'Sysmon 10', 'lsass.exe', r['SourceProcessId'], 'GrantedAccess ' + r['GrantedAccess'] + ' | ' + r['CallTrace'][-60:]) for r in unk if B(r['TargetImage']).lower() == 'lsass.exe']
remote = [r for r in rows if r['EventCode'] == '8' and mal(r['SourceImage'])]
S['B7'] = dict(c2=c2, ps_backdoor=len(psbd), unknown_calltrace=len(unk), targets=len(set(r['TargetProcessId'] for r in unk)),
               bursts={f'{k[0]} pid {k[1]}': v for k, v in sorted(burst.items())}, lsass=len(lsass), sysmon8_from_malware=len(remote),
               crypt_loads=[x for x in loads if 'crypt' in x[2] or 'rsaenh' in x[2]])
dump('B7_memory_backdoor.csv', sorted(c2 + psbd + loads + lsass), ['time', 'source', 'object', 'pid', 'detail'])
dump('B7_unbacked_calltrace_process_access.csv', [(t(r), r['SourceProcessId'], B(r['TargetImage']), r['TargetProcessId'], r['GrantedAccess'], r['CallTrace'][-90:]) for r in unk],
     ['time', 'source_pid', 'target', 'target_pid', 'access', 'calltrace_tail'])

# full malicious process tree (both chains) for the report
tree = [(t(r), r['ProcessId'], r['ParentProcessId'], B(r['ParentImage']), B(r['Image']), r['IntegrityLevel'], r['User'], r['CommandLine'][:160])
        for r in rows if r['EventCode'] == '1' and (mal(r['Image']) or mal(r['ParentImage']) or 'rylubd' in r['CommandLine'])]
dump('process_tree_malicious.csv', sorted(tree), ['time', 'pid', 'ppid', 'parent', 'image', 'integrity', 'user', 'command'])
S['totals'] = dict(events=len(rows), by_source=collections.Counter(src(r) for r in rows).most_common())
json.dump(S, open(os.path.join(OUT, 'behaviours_summary.json'), 'w'), indent=1, default=str)
for k, v in S.items():
    if k != 'totals': print(k, json.dumps(v, default=str)[:600])
