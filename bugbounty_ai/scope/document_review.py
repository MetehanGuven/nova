"""Read-only review of official prose; incomplete evidence is never permission.

The paragraph grammar was checked against bounty.github.com/scope. This is a
bounded document reader, not a platform-wide authorization parser.
"""
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit


class DocumentBlocks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.blocks, self.links, self.headings = [], [], set()
        self.heading = False
        self.skip = 0
        self.buffer, self.href, self.label = [], None, []

    def flush(self):
        value = ' '.join(''.join(self.buffer).split())
        if value:
            if self.heading: self.headings.add(len(self.blocks))
            self.blocks.append(value)
        self.buffer = []

    def handle_starttag(self, tag, attrs):
        if tag in ('script','style','nav','header','footer','noscript'):
            self.skip += 1
        if self.skip:
            return
        if tag in ('p','li','h1','h2','h3','h4','section','div','br'):
            self.flush()
        if tag in ('h1','h2','h3','h4'): self.heading = True
        if tag == 'a':
            self.href, self.label = dict(attrs).get('href'), []

    def handle_endtag(self, tag):
        if tag in ('script','style','nav','header','footer','noscript'):
            self.skip = max(0,self.skip-1)
            return
        if self.skip:
            return
        if tag == 'a' and self.href:
            self.links.append((self.href, ' '.join(''.join(self.label).split())))
            self.href = None
        if tag in ('p','li','h1','h2','h3','h4','section','div'):
            self.flush()
        if tag in ('h1','h2','h3','h4'): self.heading = False

    def handle_data(self, data):
        if not self.skip:
            self.buffer.append(data)
            if self.href: self.label.append(data)


def review_document(result):
    if result.document_metadata is not None:
        from .rule_meaning import interpret_facts
        review = {key:result.document_metadata[key] for key in ('facts','references','notice')}
        review['interpretation'] = interpret_facts(review['facts'])
        return review
    parser = DocumentBlocks()
    parser.feed(result.raw_content or '')
    parser.flush()
    facts = []
    exceptions = False
    for index, line in enumerate(parser.blocks, 1):
        if index-1 in parser.headings: exceptions = False
        match = re.search(r'(?:^|\. )All subdomains under ([a-z0-9.-]+) are in-scope(?: (except):|\.)$', line)
        category, value = None, None
        if match:
            category, value = 'in_scope', '*.'+match[1]
            exceptions = bool(match[2])
        elif exceptions and re.fullmatch(r'(?:\*\.)?[a-z0-9_.-]+\.[a-z]{2,}', line):
            category, value = 'out_of_scope', line
        else:
            exceptions = False
            if re.search(r'\b(?:must use accounts you own|accounts? that .*own)\b',line,re.I):
                category = 'account_condition'
            elif re.search(r'\b(?:traffic|requests per|rate limit|concurrent)\b',line,re.I):
                category = 'traffic_condition_unresolved'
            elif re.search(r'\b(?:never|do not|must|should not|only test|not in scope|not allowed)\b',line,re.I):
                category = 'condition_requires_review'
        if category:
            facts.append({'category':category, 'value':value, 'excerpt':line[:512],
                'location':f'html-block:{index}', 'source_url':result.source_url,
                'fetched_at':result.fetched_at, 'content_hash':result.content_hash,
                'authority':'source_observation_not_execution_permission'})
    references=[]
    for href,label in parser.links:
        url=urljoin(result.final_url,href)
        if urlsplit(url).scheme not in ('http','https'): continue
        references.append({'url':url,'label':label[:120], 'linked_from':result.final_url,
            'relationship':'same_origin' if urlsplit(url).netloc==urlsplit(result.final_url).netloc else 'cross_origin_unverified',
            'read':False})
    return {'facts':facts, 'references':references,
            'notice':'Belge gözlemi; dış hedef yetkisi değildir. Sayısal hız, eşzamanlılık, HTTP metotları ve hesap/etki koşulları ayrıca doğrulanmalıdır.'}
