"""Offline normalized firewall policy review. No network or write operations."""
import argparse, csv, json

def analyze(rows):
    findings=[]
    for r in rows:
        name=r.get('name','').strip() or '<unnamed>'
        kind=r.get('kind','').strip().lower()
        def add(check,severity): findings.append({'rule':name,'check':check,'severity':severity})
        if kind=='security' and r.get('action','').strip().lower()=='allow':
            for field,check,severity in [('security_profile','MISSING_SECURITY_PROFILE','high'),('log_end','LOGGING_DISABLED','medium')]:
                value=r.get(field,'').strip().lower()
                if not value: add('UNKNOWN_'+field.upper(),'info')
                elif value in {'none','no','false','0'}: add(check,severity)
        elif kind=='nat':
            source=r.get('source','').strip().lower(); dest=r.get('destination','').strip().lower()
            if source in {'any','*'} and dest in {'any','*'}: add('BROAD_NAT_SCOPE','medium')
            if not source or not dest: add('UNKNOWN_NAT_SCOPE','info')
            if not r.get('translation','').strip(): add('UNKNOWN_TRANSLATION','info')
        elif kind!='security': add('UNKNOWN_RULE_KIND','info')
    return findings

def main():
    p=argparse.ArgumentParser(); p.add_argument('policy'); args=p.parse_args()
    with open(args.policy,encoding='utf-8-sig',newline='') as f: result=analyze(csv.DictReader(f))
    print(json.dumps({'findings':result,'count':len(result)},indent=2))

if __name__=='__main__': main()
