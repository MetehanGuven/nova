"""Anonymous, read-only platform documents. No target requests or credentials.

HackerOne's public application data is a separate document transport, not a
research tool. Queries are fixed; source text cannot supply operations or URLs.
Submission eligibility is retained verbatim, never compiled as testing consent.
"""
import hashlib
import html
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from ..core.actors import utc_now_iso
from .rules_acquisition import AcquisitionResult, AcquisitionStatus

ENDPOINT = 'https://hackerone.com/graphql'
QUERY = '''query NovaPublicDocument($handle: String!) {
 team(handle: $handle) { handle policy structured_scopes(first: 100) {
  edges { node { asset_identifier asset_type eligible_for_submission eligible_for_bounty instruction } }
  pageInfo { hasNextPage endCursor }
 } }
}'''


def match_hackerone(url):
    try:
        p = urllib.parse.urlsplit(url)
        if p.scheme != 'https' or p.hostname != 'hackerone.com' or p.port not in (None,443) or p.username or p.password or p.fragment:
            return None
        path = re.fullmatch(r'/([a-zA-Z0-9_][a-zA-Z0-9_-]{0,99})(?:/(policy_scopes|policy_and_scope))?/?',p.path)
        if not path or p.query not in ('','type=team'):
            return None
        if path[1] in ('login','signup','graphql','directory','users','reports','settings'):
            return None
        return path[1], path[2] == 'policy_scopes'
    except ValueError:
        return None


def acquire_hackerone(client, url, *, max_bytes, timeout_s):
    matched = match_hackerone(url)
    if matched is None:
        raise ValueError('Unsupported platform document URL')
    handle, scopes = matched
    now = utc_now_iso()
    def failure(status, reason):
        return AcquisitionResult(status,url,url,None,'','',now,reason)
    valid, _ = client.guard.validate_url(ENDPOINT)
    if not valid:
        return failure(AcquisitionStatus.SSRF_BLOCKED,'Platform document destination denied')
    body = json.dumps({'query':QUERY,'variables':{'handle':handle}}).encode()
    request = urllib.request.Request(ENDPOINT,data=body,method='POST',headers={
        'Content-Type':'application/json','Accept':'application/json',
        'User-Agent':'Nova-Rules-Observer/1.0 (Read-Only)'})
    try:
        # Existing no-redirect and connect-time SSRF handlers remain in force.
        # No authentication/cookies are copied from a browser or target account.
        with client._opener.open(request,timeout=timeout_s) as response:
            if response.status != 200:
                return failure(AcquisitionStatus.SOURCE_UNAVAILABLE,'Platform document unavailable')
            raw=response.read(max_bytes+1)
            if len(raw)>max_bytes:
                return failure(AcquisitionStatus.PARSING_FAILED,'Platform document size limit exceeded')
        data=json.loads(raw)
        if not isinstance(data,dict) or not isinstance(data.get('data'),dict):
            raise ValueError('Missing platform document object')
        if data.get('errors'):
            return failure(AcquisitionStatus.PARSING_FAILED,'Platform returned an incomplete or unsupported document query')
        team=data['data']['team']
        if not isinstance(team,dict) or team.get('handle')!=handle:
            return failure(AcquisitionStatus.AUTHENTICATION_REQUIRED,'Public document unavailable; use the official page to review access. No login bypass or automatic retry.')
        policy=team['policy']; structured=team['structured_scopes']
        if not isinstance(policy,str) or not policy.strip() or not isinstance(structured,dict):
            raise ValueError('Missing document')
        if structured['pageInfo']['hasNextPage'] is not False:
            return failure(AcquisitionStatus.PARSING_FAILED,'Scope exceeds the bounded first page; incomplete scope cannot grant permission')
        rows=[e['node'] for e in structured['edges']]
        if len(rows)>100:
            raise ValueError('Scope bound exceeded')
        required={'asset_identifier','asset_type','eligible_for_submission','eligible_for_bounty','instruction'}
        for row in rows:
            if (not isinstance(row,dict) or set(row)!=required or
                any(not isinstance(row[k],str) for k in ('asset_identifier','asset_type')) or
                row['instruction'] is not None and not isinstance(row['instruction'],str) or
                any(type(row[k]) is not bool for k in ('eligible_for_submission','eligible_for_bounty'))):
                raise ValueError('Unsupported scope row')
        document=rows if scopes else policy
        version=hashlib.sha256(json.dumps(document,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        facts=[]
        lines=[]
        if scopes:
            for i,row in enumerate(rows):
                excerpt=json.dumps(row,ensure_ascii=False,sort_keys=True)
                lines.append(excerpt)
                facts.append({'category':'submission_asset','value':row['asset_identifier'],
                    'excerpt':excerpt,'location':f'graphql:/data/team/structured_scopes/edges/{i}/node'})
        else:
            for i,line in enumerate(policy.splitlines(),1):
                if not line.strip():continue
                lines.append(line)
                facts.append({'category':'source_clause','value':None,
                    'excerpt':line,'location':f'graphql:/data/team/policy#line:{i}'})
        for fact in facts:
            fact.update(source_url=url,fetched_at=now,content_hash=version,
                authority='source_observation_not_execution_permission')
        content=''.join('<p>'+html.escape(line)+'</p>' for line in lines)
        if not scopes:
            content+='<a href="/'+handle+'/policy_scopes">Official scope</a>'
        references=[]
        for label,href in re.findall(r'\[([^\]]*)\]\((https?://[^\s)]+)\)',policy):
            references.append({'url':href,'label':label[:120],'linked_from':url,
                'relationship':'unread_document','read':False})
        return AcquisitionResult(AcquisitionStatus.SUCCESS,url,url,content,version,'text/html; charset=utf-8',now,
            document_metadata={'platform':'hackerone-public-v1','transport_url':ENDPOINT,'facts':facts,
                'references':references,'notice':'Anonim resmî belge verisi. Başvuru uygunluğu test izni değildir. Bağlı dış belgeler okunmadı; hükümler yürütme politikasına otomatik çevrilmez.'})
    except urllib.error.HTTPError as exc:
        status=AcquisitionStatus.AUTHENTICATION_REQUIRED if exc.code in (401,403) else AcquisitionStatus.SOURCE_UNAVAILABLE
        return failure(status,'Official platform access denied or unavailable; no bypass, redirect or retry')
    except (OSError,ValueError,TypeError,KeyError):
        return failure(AcquisitionStatus.PARSING_FAILED,'Public platform document could not be safely acquired')
