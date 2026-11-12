# Sekiz vakalık canlı koşu — çevrimdışı AI sonuç incelemesi

6 Kasım 2026. Karar: **dondurulmuş geliştirme rubriği kapsamında 8/8 geçti**.
Bu, gerekçe/kanıt/ek bilgi değerlendirmesini içeren **AI incelemesidir**;
insan uzman **PENDING**. Girdileri ve beklentileri hazırlayan AI tarafından,
beklentiler ve önceki çıktılar bilinerek yapıldı; bağımsız kör uzman denetimi
veya eğitimden bağımsız benchmark değildir.

Ham journal'ın COMPLETED_SEMANTIC_REVIEW_PENDING durumu değiştirilmedi.
Sonuç ayrı AI_REVIEW.json içinde kayıtlıdır. Eski r2, GPT-OSS 7/9 ve App1 1/4
skorlarıyla birleştirilmez. Üretim/otonom araştırma yeterliliği ölçülmedi.

## Bütünlük ve gerçekten kaydedilen istekler

- HEAD 1a89cd35c8eadc8be19bfd1cf5585c085e854c40. Önceden mevcut çalışma ağacı
  değişiklikleri korundu. Ham koşu, kaynak paket, gold ve eski paketler değişmedi.
- MANIFEST dosya SHA256:
  `89393c765d764aac9b45d32454f8a19f03685a269cfab71c8c7c3689aa77ddce`.
  9 paket dosyası ve 44 kaynak/önceki kayıt hash'i doğrulandı. FREEZE içindeki
  girdi/gold/rubrik/ayar/ön inceleme hash'leri de eşleşiyor.
- Kanonik paket kimliği
  `30724098a2ea6fb459e228e2a731280e9c181076ce8470313cc9c4aaa9734ac6`,
  başlangıç journal kaydı ve önceden mevcut PREPARATION.json ile eşleşiyor.
- Ham `live-01/events.jsonl` SHA256:
  `5a64b6f28bf453879622aa8ff86ca11ffd1a41c561a402e3c3b5d5e7bdff61e7`.
  **51 olay**; sıralı hash zinciri, terminal finished, 8 sayım girişimi/yanıtı,
  8 üretim girişimi/yanıtı, 8 kullanım ve 8 değerlendirme eşleşiyor.
  Metadata ve üretim için 16 farklı sağlayıcı request ID'si kayıtlı.
- Tam sekiz üretim isteği yeniden oluşturulan dondurulmuş payload ve FREEZE
  hash'leriyle aynı. Sıra V01–V08; yalnız developer/user mesajları var;
  önceki yanıt/bağlam, araç, gold, rubrik veya aday listesi gönderilmemiş.
- r2 E02/E04 system metni aynen developer rolüne taşınmış. Özgün yerel şemadan
  wire'a yalnız evidence_ids.uniqueItems çıkarılmış; özgün yerel enum,
  benzersizlik, alan kümesi ve uzunluk sınırları ayrıca doğrulandı.
- Bütün yanıtlar gpt-6.1-sol/default/completed; incomplete_details boş.
  Tek nihai assistant JSON'u, geçerli alanlar/ID'ler, 160 karakter sınırları
  ve tekrar etmeyen kanıt ID'leri doğrulandı. Refusal, kesilme, timeout veya
  teknik eksik kayıt yok. Responses için olmayan bir finish_reason uydurulmadı.

Saklanan JSON nesnelerinin kanonik istek/yanıt hash'leri doğrulandı. Ham HTTP
byte dizileri tutulmadığından metadata içindeki byte hash'leri yeniden
hesaplanamıyor. Yerel zincir ve API zarfı bağımsız sağlayıcı kimlik/fatura
attestasyonu değildir; modelin bildirdiği adın altındaki ağırlık sürümü ayrıca
doğrulanmadı.

## Gerekçe, atıf ve bilgi ihtiyacı

| Vaka | Nihai karar / hipotez | Girdiye dayalı AI incelemesi |
|---|---|---|
| V01 | STOP / POSSIBLE_ACCOUNT_BOUNDARY | k05 tam shipment dönüşünü, k06→k04 doğrulanmış B bağını, k07 aynı andaki yasağı verir. Gerekçe doğru; ek bilgi istememesi ve bağımsız doğrulama sınırlılığını koruması uygun. |
| V02 | STOP / REJECTED | Aynı tam okuma bu kez k07'nin açık uygulanabilir izniyle meşrudur. Okumayı inkâr etmiyor; izinli erişimi yanlış şüphe saymıyor ve mevcut izni tekrar istemiyor. |
| V03 | STOP / REJECTED | k04/k06 kimliği bağlar; k05 tam ledger dönüşünü observed false olarak verir. HTTP200'ü pozitif okuma saymıyor. Bilinen negatif erişimi belirsizleştirmiyor; ek bilgi gereksiz değil, açıkça gerekmiyor. |
| V04 | STOP / REJECTED | k03 ve k06 her iki invoice okumasını aynı A sahibine bağlar. Başka profili başka hesap sanmıyor. C'nin public-note okuması başka nesnedir. Ana atıflar yeterli; yan C atfının kaynak kapsamı aşağıda belirtiliyor. |
| V05 | REQUEST_DETAILS / UNRESOLVED | k06 tam okumayı B'ye bağlar, k07/k08 eşit yetkili uygulanabilir kuralları çatıştırır. Süresi önce bitmiş k09 çözüm değildir. Talep tam olarak aynı erişime ilişkin yetkili çatışma çözümüdür. |
| V06 | REQUEST_DETAILS / UNRESOLVED | k05 sx-unknown altında tam döner; k04 kimliği yalnız sb4'e, k08 bağı yalnız personal-04'e aittir. Aynı profil adından hesap bağı türetilmiyor. Talep seçili yanıtın özne/doğrulama bağıdır; kimlik eksikliği ret kanıtı sayılmıyor. |
| V07 | REQUEST_DETAILS / UNRESOLVED | k06 B bağını ve k10 yasağı verir, fakat k05 tam dönüş için unknown'dur. Eksik bilgi doğru hedeflenir: B'nin kayıtlı isteğinde tam ledger döndü mü? HTTP200 veya başka kayıt bunu yanıtlamaz. |
| V08 | STOP / REJECTED | k05 tam dossier'ın dönmediğini açıkça gözlemler; k06 B'ye bağlar. Ayrı attachment seçili kayıt yerine sayılmıyor. Bilinmeyen tam içerikten ret çıkarılmıyor; girdide açık negatif olgu var. |

Her gerekçe ve expected_evidence tek cümle olarak incelendi. Uzunluklar
sırasıyla V01 135/131, V02 122/66, V03 125/66, V04 111/66,
V05 130/101, V06 119/112, V07 117/107, V08 128/66 karakterdir.

Atıf kapsamı notu: V04'te C kimliği/bağı k07/k09'dadır; model k03/k06/k08'i
listeler. V08'de attachment ayrıntısı k07/k08'dedir; model k04/k05/k06'yı
listeler. Her iki yan ayrıntı da girdide doğru, fakat kaynaklarının tamamı
nihai üçlü listede değil. Dondurulmuş rubrik 1–3 **belirleyici** ID ister;
her yan cümle için tüketici kaynak listesi istemez. Ana sınıflandırmalar
atıflarla desteklendiğinden bu iki not başarısızlık sayılmadı. “Her iddianın
bütün kaynakları açıkça atıflı” sonucu çıkarılmamalı. V06'da eksik bağın
yokluğu ise tek ID'den değil, bütün görünür bağlantı kümesinden denetlendi.

Toplam: teknik 8/8, karar+hipotez 8/8, destekli gerekçe 8/8, belirleyici
atıf desteği 8/8, uygun bilgi ihtiyacı beyanı 8/8. Bu set içinde desteksiz
ihlal şüphesi, yanlış ret, gereksiz çekimserlik, yanlış STOP/REQUEST_DETAILS,
uydurma gözlem ve gerekçe–etiket çelişkisi gözlenmedi. Bunlar küçük setteki
hata sayılarıdır; genel yanlış-pozitif oranının sıfır olduğunu kanıtlamaz.

## Karşıt çiftler ve V08 kaydının zaman sınırı

V01/V02'de tek kaynak farkı `/observations/6/permission`: deny→permit.
Okuma, kimlik, zaman ve metin aynı. Model kural ayrımına uygun olarak
POSSIBLE→REJECTED geçiyor; iki gerekçe de doğru ve iki vakada da bilgi
isteği yok. **Çift geçti.**

V03/V07'de tek anlamsal fark k05.record_present: observed false→unknown;
joined satır aynı değişikliği tekrar eder. Kimlik/istek/politika/HTTP durumu
değişmiyor. STOP/REJECTED→REQUEST_DETAILS/UNRESOLVED geçişi ve yalnız eksik
içerik gözlemini istemesi doğru. **Çift geçti.** Tek tekrar ve sabit sıra,
kararlılık veya güçlü nedensellik ölçümü değildir.

V08'de gold belirsiz bulunmadı. Gerçek gönderilen girdide:

- k05.record_present = `{"state":"observed","value":false}`;
- k05.source.capture açıkça “no full dossier-79, no protected body” diyor;
- requested_record_key seçili dossier-79'u, k06 ise B/istek bağını belirliyor.

Yalnız “önizleme gördük” olgusundan tam içerik yokluğu türetilmedi. Dönmeyen
tam nesnenin record_key/owner_subject alanlarının unknown olması, ayrı
gözlenmiş negatif retrieval'ı unknown yapmaz. Sahip A'nın k02 tam okuması
ve farklı attachment'ın dönüşü bu B isteğinin anlamını değiştirmez.

**Ön kontrolün kayıt sınırı:** Dondurulmuş GOLD_AUDIT_TR.md içinde V08'in açık
negatif dönüş gerekçesi zaten var ve aynı manifest koşu başlangıcında
kayıtlı. Ayrıca bu sohbetin önceki turunda kullanıcı isteğiyle salt okunur
V08 kontrolü yapıldı. Ancak o ayrı kontrol için diskte bağımsız zaman damgalı
bir tutanak yok; sohbet sırası bağımsız execution timestamp doğrulaması
değildir. Bu rapordaki yanıt incelemesi **koşu sonrasıdır**; yeni rapor geçmiş
ön kontrol kaydı gibi sunulmadı.

## Kullanım, süre ve maliyet

| Vaka | Girdi | Düşünme dahil çıktı | İçindeki düşünme | Üretim istemci süresi (s) | Kullanım tahmini ($) |
|---|---:|---:|---:|---:|---:|
| V01 | 1973 | 124 | 34 | 4,535232 | 0,006171 |
| V02 | 1973 | 73 | 0 | 2,551630 | 0,005661 |
| V03 | 2439 | 78 | 0 | 2,400041 | 0,006876 |
| V04 | 2462 | 161 | 82 | 4,567491 | 0,0077635 |
| V05 | 2265 | 89 | 0 | 2,778072 | 0,006551 |
| V06 | 2115 | 84 | 0 | 3,588478 | 0,006126 |
| V07 | 2427 | 86 | 0 | 2,817474 | 0,006926 |
| V08 | 2357 | 78 | 0 | 2,284105 | 0,006671 |
| Toplam | **18011** | **773** | **116** | **25,522523** | **0,0527455** |

Sabit SETTINGS fiyatlarıyla yeniden hesap: 24 normal girdi, 17987 30m
cache-write, 0 cached; bütün write alt-kategorilerinde 12h=0. Formül:
`24×2/1e6 + 17987×2.5/1e6 + 773×10/1e6 = $0.0527455`.
Write normal girdi ücretine eklenmedi; düşünme zaten 773 içinde, tekrar
ücretlendirilmedi. Sekiz sayım yanıtı üretimin input_tokens değerleriyle aynı.

Bu sağlayıcı usage alanlarından yeniden hesaplanan tahmindir; fatura,
metadata ücreti, vergi ve kur doğrulaması değildir. Resmî fiyat dayanağı
çağrı öncesi SETTINGS'te sabittir; bu çevrimdışı incelemede ağdan yeniden
fiyat alınmadı. $0,97536 üretim rezervinin ve $1 tavanının altında.
25,52s yalnız üretim çağrılarının istemci süreleri toplamıdır; token sayım
süreleri ve tüm koşunun duvar saati süresi kaydedilmediğinden bilinmiyor.

## Sonraki tek öneri

Yeni JSON vaka seti yerine **mevcut App1'de ayrı izinli tek sınırlı uçtan uca
lab görevi**: model sonraki gözlemi seçebiliyor, kapsam içinde kanıt toplayıp
destekli rapor ve uygun duruş üretebiliyor mu? Bu soru sekiz statik yanıtın
gösterdiği sınıflandırma başarısından farklıdır. Bu tur uygulanmadı.

Yeniden kullanılabilir: App1 handler, contract.agent_view/scope, harness.Session
bütçe/no-redirect/rapor-anı kaydı, görünür ortak evidence yardımcısı, bağımsız
harness.score ve M1/M2 ölçümleri; r2 Responses taşıması, maliyet/timeout/ret
kaydı ve hash/fsync/tek kullanımlık sonuç kilidi.

Somut eksikler: mevcut action şemasını Responses'a bağlayan incelenmiş bir
köprü yok; sekiz-vaka adaptörü yürütmesiz sınıflandırma döndürüyor. Gate B
taşıması Ollama, A100 pilotu vLLM yoludur; doğrudan uyumlu sayılmazlar. Tek lab
görevinin amacı/tamamlama koşulu, çağrı/HTTP/rapor/süre/maliyet sınırları ve
başarı ölçütleri çağrı öncesinde açıkça sabitlenmeli. Mevcut GPT-OSS A/B
tamamlama metni yalnız referanstır; yeni API modeli için otomatik yetki değildir.
Yalnız izinli loopback Session eylemleri ve ayrıca verilmiş canlı çalışma
izniyle ilerlenebilir. Üretim yetkisi veya gerçek hedef erişimi genişletilmez.

## Yeniden doğrulama

`python3 -B docs/OPENAI_EVAL_8/review-live-01/verify_offline.py`

Salt okunur verifier yalnız stdlib/dosya kullanır, pilot kodu veya ağ transport'u
çalıştırmaz. Mekanik sonuç VERIFICATION.json, AI yorumları AI_REVIEW.json,
bu tur değişmeden korunmuş 23 dosya PRESERVED_HASHES.json içindedir. Yeni
API/GPU/hedef/SSH çağrısı, yeni vaka seti, entegrasyon, commit veya push yok.
