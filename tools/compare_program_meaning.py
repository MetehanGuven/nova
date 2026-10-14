"""Compare explicit human-authored expectations with acquired document meaning.

Input is already acquired public document metadata, not target traffic. Missing
meaning is different from an unsupported, correctly identified obligation. This
is a bounded field comparison, not a score for understanding the entire policy.
"""
import argparse
import json
from pathlib import Path
from bugbounty_ai.scope.rule_meaning import interpret_facts


def compare(gold, sources):
    parsed={s['url']:interpret_facts(s['metadata']['facts']) for s in sources}
    results=[]
    for item in gold['items']:
        clauses=parsed.get(item['source_url'],{}).get('clauses',[])
        selected=[c for c in clauses if c['kind'] in item['required_kinds']]
        if 'submission_scope' in item['required_kinds']:
            selected=[c for c in selected if c['values'].get('asset_identifier')==item['target']]
        missing=set(item['required_kinds'])-{c['kind'] for c in selected}
        mismatch=[k for k,v in item['expected_values'].items() if not any(c['values'].get(k)==v for c in selected)]
        for kind, fields in item.get('expected_fields', {}).items():
            matching=[c for c in selected if c['kind']==kind]
            for key, value in fields.items():
                if matching and not any(c.get(key)==value for c in matching):
                    mismatch.append(kind+'.'+key)
        if selected and not any(c['location']==item['location'] for c in selected):
            mismatch.append('source_location')
        if any(c['grants_permission'] is not False for c in selected):
            mismatch.append('grants_permission')
        outcome=('omitted' if missing else 'misinterpreted' if mismatch else
            'interpreted' if all(c['support']=='INTERPRETED' for c in selected) else 'review_or_unsupported')
        results.append({'id':item['id'],'result':outcome,'missing':sorted(missing),
            'value_mismatch':mismatch,'source_url':item['source_url'],
            'source_locations':[c['location'] for c in selected],
            'source_versions':sorted({c['content_hash'] for c in selected}),
            'note':'Only the declared normalized fields were compared; exceptions and uncompiled clauses still require review.'})
    return results


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('acquired_metadata',type=Path)
    parser.add_argument('--gold',type=Path,default=Path(__file__).resolve().parents[1]/'bugbounty_ai/tests/fixtures/program_meaning_gold_82.json')
    args=parser.parse_args()
    print(json.dumps(compare(json.loads(args.gold.read_text()),json.loads(args.acquired_metadata.read_text())),indent=2,ensure_ascii=False))
