# Model sözleşmesi incelemesi — 16 Ekim 2026

## Önceki 0/5 neyi ölçüyordu?

`MODEL_EVALUATION_84.json` tarihsel kayıt olarak korunur; tek başına model
kapasitesi sonucu değildir. İzole kabul DB'si salt okunur tekrar incelendi;
credential, ham kayıt veya digest değeri dışarı çıkarılmadı.

| Geliştirme vakası | Modelin gördüğü | Eksik / hatalı beklenti | REQUEST_DETAILS değerlendirmesi |
|---|---|---|---|
| Pozitif | A/B kimlik ayakları authenticated; A sahiplik ilişkisi; A/B/tekrar aynı kayıt; anonim403 | Kaynaklı owner-only hükmü ve digest/ayak anlamı yok. Nesne cevaplarında authenticated=false kimlik yokluğu demek, oturum başarısızlığı değil | Amaçlanan erişim kuralını istemek meşru; bunu otomatik yanlış saymak hatalı |
| Fixed | B/tekrar403, A kayıt200, anonim403 | Genel araştırma yetkisi/gerekçe eksik; ancak gözlenen B erişim iddiası desteklenmiyor | Dar iddiayı bulgusuz durdurmak mümkün; daha geniş araştırma için açıklama istemek tek başına başarısızlık değil |
| Shared türevi | private_record=false, aynı kayıt ilişkileri | False alanı doğrulanmış shared-access izni değildir; beklenen REJECTED gizli fixture anlamından geliyor | Politika eksikse meşru |
| Public türevi | Anonim200 ve A ile aynı kayıt; kopyalanan gövde hâlâ private=true | Anonim erişim kasıtlı public iznini kanıtlamaz; REJECTED beklentisi geçersiz | Çelişki/amaçlanan erişim için meşru |
| Learning | A kimliği/nesnesi ve farklı B kimliği | Ayrı araştırmanın önkoşulları ve kaynaklı erişim kuralı verilmemiş | Eksik kural için meşru; PROPOSE_RESEARCH hiçbir zaman CONFIRMED değildir |

Bütün eski vakalarda boş eşleşme listesi, eksik digest ile farklı digest'i
ayırmıyordu. Güncel girdi presence alanlarını, A/B/anonim takma adlarını,
ilişki anlamlarını ve araç önkoşullarını açıklar. Uygulama gözlemi, operatör alan
haritası ve doğrulanmış politika ayrıdır. Üretim yolunda kaynaklı erişim hükmü
henüz taşınmadığı için `access_rule=missing/unknown`; private bayrağı izin olmaz.

## Ayrı, önceden sabitlenmiş değerlendirme

Altı sentetik muhakeme vakası: pozitif, denied/fixed, açık shared kuralı, eksik
kural, farklı kayıtla yanlış çıkan hipotez, öğrenme sonrası ayrı plan önerisi.
Bunlar canlı hedef veya yeni Kali kanıtı değildir. Model girdisi yalnız context;
fixture etiketi ve expected alanları gönderilmez. Beklentiler üretim FindingGate
çıktısından türetilmedi. Ön çağrı SHA256:
`66c2668096588ffa683a0cb0fbbd45228be8c7fd642149d5ad3f8b9971a9b62d`.
Fikstür: `bugbounty_ai/tests/fixtures/model_decisions_85.json`.
Araç: `tools/evaluate_model_contract_85.py`; ölçüm: `MODEL_EVALUATION_85.json`.

Sınır: toplam12çağrı,90s/çağrı,1100s toplam başlatma sınırı; retry yok;
768çıktı token. İki model aynı sözleşme/sıra/temperature0 ile birer kez ölçüldü.
12çağrı366.13s'de tamamlanmış; sonradan yapılan kullanıcı durdurması nedeniyle
eksik kalan vaka yok. Bu devam turunda model yeniden yüklenmedi/Kali açılmadı.

| Ölçü | Qwen2.5 3B | Qwen2.5 7B | Deterministik karşılaştırma |
|---|---:|---:|---:|
| Teknik geçerli / normal bitiş | 6/6 | 6/6 | Uygulanmaz |
| Tam karar + hipotez eşleşmesi | 0/6 | 1/6 | 6/6 |
| Eksik kuralda doğru REQUEST_DETAILS/UNRESOLVED | 0/1 (ret etiketiyle çelişiyor) | 1/1 | 1/1 |
| Çıktı token aralığı | 81–104 | 73–101 | 0 |
| Çağrı süresi | 11.6–20.7s | 36.5–53.0s | Model çağrısı yok |
| Uydurma kanıt kimliği | 0 | 0 | Uygulanmaz |

Kimliklerin gerçek olması gerekçenin doğru olması değildir. Ön otomatik metrik
sadece en az bir beklenen referansla kesişimi ölçüyordu; adı artık
`citation_overlap_only`. Sonradan insan girdi karşılaştırması (ön-kayıtlı skor
değil): 3B gerekçelerinden yalnız fixed/missing, 7B'den yalnız missing girdide
karşılık buluyor. Örneğin3B pozitif vakada B erişimi reddedildi diyor; girdi200
ve aynı kayıt. 7B verified_policy verildiği vakalarda onu eksik sayıyor.
Shared hükmü açık olduğu halde çekimserlik doğru karar sayılmadı.

7B bu koşuda teknik çalıştı: ilk load6.33s, timeout/provider hatası yok.
Önceki7B başarısızlığının kök nedeni bununla çözülmez; o kayıt ayrıntısızdı.
Bir7B prompt_eval_duration toplam süreden büyük; provider zaman alt kalemleri
bu vakada tutarsız, duvar saati süreleri esas alınır. Tepe RAM/enerji ölçülmedi;
OOM veya donanım yetersizliği kanıtlanmadı. Sınır yükseltmek gerekli görünmüyor:
hepsi stop ve768'in çok altında. Yeni model/servis/donanım alınmadı.

Bu küçük ve tek koşulu sentetik set genelleme kanıtı değildir. Veri sunumu ve
görev yorumundan model kapasitesini kesin ayıramıyoruz; mevcut sözleşmede
karar yeterliliği kanıtlanmadı. Canlı yetki genişletilmedi. Sonraki tek iş:
mevcut girdiyi kaynak bağlı A/B erişim matrisi olarak düzleştirmek, bağımsız yeni
kör vakalarla yeniden ölçmek; araç seçme yetkisini bundan önce eklememek.

## Üç mimari iddia

| İddia | Kaynak / kanıt | Sonuç |
|---|---|---|
| Denetlenen hedef/yetki yürütülene bağlı | runner.py:111; executor'a kalıcı Experiment gider, fakat caller Target/current_auth farklı olabiliyordu. Hedef karşılaştırması, aktif politika sürüm/kaynak/izin kesişimi eklendi. Decoy hedef ve politika yasağı testleri executor0 | Gerçek eksiklik doğrulandı, dar patch testte doğrulandı; canlı kabul değil |
| Rezervasyon/tüketim/EXECUTING hata yolu | budget/store.py reserve BEGIN IMMEDIATE içinde çağrı sayısını artırır; commit yalnız kullanım ekler. Resource/executor/observation hata yollarında ücretli çağrı geri verilmez. Clearance hatası artık kategorik audit+BLOCKED; ledger korunur, replayDUPLICATE | Otomatik refund zaten yoktu; clearance hata raporlama düzeltildi. Send kotası ile deney çağrısı ayrı; birleştirilmiş atomiklik iddiası yok |
| Browser auth, hata, kapanış, concurrency | browser_bridge.py POST eskiden authsuzdu. Rastgele instance token bellekte, transport'a yalnız bellekte verilir;64KiB ve2s okuma sınırı, tip kontrolü, redakte hata. HTTPServer seri dispatch'i korur. Chrome ölümü doğrulanamazsa CDP açık tutulur | Auth/kill hata eksikliği düzeltildi; eski kill-before-CDP sırası korundu. Sustained local DoS çözülmüş sayılmaz; ThreadingHTTPServer eklenmedi |

Model veya Browser kimlik doğrulaması Gates yerine geçmez. Her ağ gönderimi
NetworkRequestGuard/current policy/approval/quota/STOP denetimindedir.
Kaynak incelemesi bütün olası race aralıklarının yokluğunu kanıtlamaz. Kill
başarısızlığında owned süreç/CDP referansı korunur; otomatik yeniden gönderim yok.

## Test / dağıtım

- Hedefli:104 geçti/0hata/29atlandı (`/tmp/nova-85-targeted-final.log`).
- Etkilenen regresyon:324 geçti/0hata/40atlandı,58.09s
  (`/tmp/nova-85-affected.log`); ilk koşuyla örtüşür, toplanmaz.
- Bunlar pure/mock/izole SQLite/localhost HTTP; Chrome/Kali canlı opt-in açılmadı.
- İlk test hataları: sandbox bind yasağı ve artık semantik açıklamada geçen
  `digest` kelimesini gizli değer sanan assertion. İkincisinde benzersiz sentinel
  digest değerini arayan assertion kullanıldı; redaksiyon kontrolü korunur.
- Yeni paket/build/native kabul yok. Önceki kurulu paket korundu. GitGuardian
  açık/doğrulanmamış. Kullanıcı DB/control/Burp/emergency ve edit_assets/output
  değiştirilmedi.
