"""Conservative source interpretation. Meaning is not execution authority.

Section context is retained; no domain/program names or expected test answers.
Unknown clauses remain reviewable. This module never supplies an allowed target.
"""
import hashlib
import json
import re

VERSION = 'meaning-v1'


def interpret_facts(facts):
    output=[]
    headings={}
    for fact in facts:
        text=fact['excerpt']; plain=re.sub(r'[*`]', '', text).strip()
        heading=re.match(r'^(#{1,6})\s+(.+)', plain)
        if heading:
            depth=len(heading[1]);headings={k:v for k,v in headings.items() if k<depth}
            headings[depth]=heading[2]
            continue
        context=' / '.join(headings.values())
        dos_context=bool(re.search(r'\bDoS\b|denial.of.service',context,re.I))
        base={k:fact.get(k) for k in ('source_url','fetched_at','content_hash','location','excerpt')}
        def add(kind, meaning, *, operation='testing', condition=None, exceptions=None, support='REVIEW_REQUIRED', values=None):
            payload={**base,'kind':kind,'meaning':meaning,'operation':operation,
                'condition':condition,'exceptions':exceptions or [],'support':support,
                'values':values or {},'section':context,'origin':'PROGRAM_RULE','grants_permission':False}
            payload['clause_id']=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
            output.append(payload)
        if fact.get('category')=='submission_asset':
            row=json.loads(text)
            add('submission_scope','Listed submission asset; eligibility is not permission to test.',
                operation='report_submission',values={k:row[k] for k in ('asset_identifier','asset_type','eligible_for_submission','eligible_for_bounty')},
                exceptions=[row['instruction']] if row.get('instruction') else [],support='REVIEW_REQUIRED')
            continue
        matched=False
        rate=re.search(r'within (\d+) requests per second \((\d+) requests per minute\) per target host across all tools and threads combined, with no more than (\d+) concurrent requests',plain,re.I)
        if rate:
            add('aggregate_rate','Aggregate ceiling per target host across all tools and threads; not a total request allowance.',condition='automated scanners',
                values={'requests_per_second':int(rate[1]),'requests_per_minute':int(rate[2]),'max_concurrent':int(rate[3]),'aggregation':'host_all_tools_threads'},support='UNSUPPORTED')
            matched=True
        if re.search(r'only with accounts.*belong to the researcher',plain,re.I):
            add('owned_accounts','Use only researcher-owned accounts, phone numbers and assets; ownership must be evidenced.',support='REVIEW_REQUIRED');matched=True
        if re.search(r'Accessing third.party accounts or confidential data is not allowed',plain,re.I):
            add('third_party_access','Third-party account or confidential-data access is forbidden.',operation='account_data_access',support='INTERPRETED');matched=True
        if re.search(r'\b(?:DoS or DDoS attacks|Distributed denial.of.service \(DDoS\) attacks)\.?$',plain,re.I):
            add('denial_of_service','Denial-of-service activity is forbidden in this section.',operation='dos',condition=context or 'source prohibition list',support='INTERPRETED');matched=True
        if 'Whenever possible' in plain and re.search(r'own .*sandbox',plain,re.I):
            add('sandbox_preference','Prefer the researcher-owned sandbox whenever possible; not an unconditional permission or requirement.',condition='whenever possible',support='INTERPRETED');matched=True
        if re.search(r'custom HTTP header in all testing traffic',plain,re.I):
            add('required_header','Identification header required on all testing traffic; formats must come from the linked source rows.',support='UNSUPPORTED');matched=True
        header=re.search(r'([A-Za-z][A-Za-z0-9-]*):\s*([^|]+<[^>]+>[^|]*)',plain)
        if header:
            add('header_format','Source-prescribed identification header template; operator value is not supplied by this document.',support='UNSUPPORTED',values={'name':header[1],'template':header[2].strip()});matched=True
        if dos_context and re.search(r'Automated tools, scripts, bots.*prohibited',plain,re.I):
            add('automation_prohibition','Automated tools, scripts and bots are prohibited for this conditional test class.',operation='dos',condition='DoS testing only',support='INTERPRETED');matched=True
        if dos_context and 'Testing window' in plain:
            add('testing_window','Conditional time window; cross-midnight day boundaries require clarification.',operation='dos',condition='DoS testing only',support='UNSUPPORTED',values={'source_window':plain.split('|')[2].strip() if plain.count('|')>=2 else plain});matched=True
        if dos_context and re.search(r'Stop immediately if service degradation is detected',plain,re.I):
            add('degradation_stop','Stop on observed degradation; static budget does not satisfy this monitoring obligation.',operation='dos',condition='service degradation detected',support='UNSUPPORTED');matched=True
        if not matched and not re.fullmatch(r'[| :\-]+',plain):
            add('unresolved','Clause has not been safely interpreted; human review required.',condition=context or None)
    return {'version':VERSION,'clauses':output,'execution_authorized':False,
        'notice':'Yorum program izni değildir. INTERPRETED yalnız belirtilen anlamdır; uygulanabilir araç/politika ayrıca doğrulanmalıdır.'}


def compiled_lineage(candidate):
    """Bind existing supported compiler rules to their exact source evidence."""
    rows=[]
    for rule in candidate.testing_rules:
        if rule.category=='request_constraint' or rule.action_or_condition in ('dos','data_modification','observe.response'):
            rows.append({'category':rule.category,'value':rule.action_or_condition,'allowed':rule.allowed,
                'provenance':rule.provenance.to_dict()})
    return {'version':VERSION,'source_revision':candidate.source_content_hash,'rules':rows}
