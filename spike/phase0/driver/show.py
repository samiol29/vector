import json,sys
for l in open(sys.argv[1]):
    r=json.loads(l); x=r['raw']; extra=''
    if r['event']=='Notification': extra=(x.get('notification_type'), x.get('message','')[:60])
    if r['event'] in('PreToolUse','PostToolUse','PermissionRequest'): extra=(x.get('tool_name'),x.get('permission_mode'))
    print(r['event'].ljust(18), r.get('phase','-').ljust(9), r.get('signal',''), r['t_start'][11:26], r.get('t_log',r.get('t_end',''))[11:26], extra)
