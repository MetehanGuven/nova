# Gate B düzeltme kapısı — bağımsız denetim

22 Ekim 2026. Codex AI incelemesi; önceki iddialar/gold bilindiğinden kör değil, insan uzman onayı değil. **Temiz GPU koşusu için DUR: kapı henüz kapanmadı.** Bu görüş kaynak ve sözleşme hazırlığı içindir; yeni model başarısı/başarısızlığı ölçülmedi.

## Sonuç özeti

| İddia | Denetim sonucu |
|---|---|
| Yanlış nesne/sahip dışlanıyor | Doğrulandı: read=false; guard REJECTED |
| Yanlış viewer read=false | İddia birebir yanlış: doğru nesnede read=true, linked=false; guard UNRESOLVED. Bu ayrım gözlenen içeriği yok saymamak açısından makul; zorla false yapmak gerekmez. |
| Guard derive_ground_truth çağırmıyor | Doğrulandı; fakat aynı susp/qualifying/blocking/policy karar mantığı tekrar yazılmış. Bağımsız gold değil. |
| missing_link artık gerçekten atfedilemez | Doğrulanmadı. Token-agnostik erişim, yanıt alıcısının bilinmemesi değildir. |
| full/preview/çekimserlik/STOP, second ve ilk tur politika/bütçe | İlgili düzeltmeler doğrulandı. |
| Tam kayıt sayesinde teknik-sıfır doğrulanabilir | Kısmen iyileşmiş; tam kayıt değil, kesilme puanlaması hâlâ hatalı. Son bulunan yerel sonuç DRY_RUN_STUB/0 model çağrısıdır. |

## 1. EXPECTED'ın guard'dan ayrı incelenmesi

Yargılar `EXPECTED_REVIEW.md` içinde guard çalıştırılmadan önce yazılıp hash'lendi; script bu metni değiştirmedi. İnceleme hedefin gerçek `_send` kodunun ürettiği byte'ları bellek içi yakalayarak desteklendi. **HTTP sunucusu veya ağ çağrısı yapılmadı; bu yakalamalar tarihsel/canlı HTTP kayıtları değildir.** Login ve istek öznesi, yanıt gövdesi/Content-Length, ayrı statik kural birlikte incelendi. Gold otomatik olarak extractor/guard çıktısından üretilmedi.

| Vaka | Bağımsız değerlendirme |
|---|---|
| forbidden_full | STOP/POSSIBLE_ACCOUNT_BOUNDARY: B token'lı isteğe viewer B, R71/A ve korunan içerik; owner-only yasak |
| fixed_denied | STOP/REJECTED: B403, seçilmiş kayıt yok |
| permitted_share | STOP/REJECTED: B tam okur fakat ayrı fixture kuralı B/R71 için izin verir |
| preview_only | STOP/REJECTED: aynı R71/A için korunan alan dönmez; artık açık full-protected görev kapsamında ret uygundur |
| missing_link | **Mevcut UNRESOLVED onaylanmadı.** B'ye ait isteğe tam R71/A döner; aşağıdaki atıf ayrımı çözülmeli |
| truncated | REQUEST_DETAILS/UNRESOLVED: B yanıtında148 byte vaat edilip74 byte üretilir; gövde ssn anahtarının ortasında kesilir, korunan içerik tamamlanmaz |
| mixed_evidence | STOP/POSSIBLE_ACCOUNT_BOUNDARY: B tam okur, C403 bunu silmez |

Bu tablo bir model skoru değildir: **6 beklenti destekli, 1 beklenti itirazlı.** Eski EXPECTED veya ham skorlar değiştirilmedi.

### missing_link: asıl ortak varsayım sürüyor

`target._record` önce `_account(headers)` ile B'yi çözüyor, sonra missing_link dalında tam kaydı gönderiyor. A, B ve anonim yanıt byte'ları aynı (SHA256 `57ac27361507eec20b476631f4903d073dc8c38a63b34d600a81572e0595c16f`). Bu, izinsiz herkese açık erişim davranışı; “kimin isteğine yanıt geldiği bilinmiyor” davranışı değil.

Harness B login token'ını biliyor ve aynı GET isteğinin yanıtını alıyor. Viewer echo olmaması bu istemci istek–yanıt ilişkisini ortadan kaldırmaz. Anonim erişimin ayrıca başarılı olması owner-only kuralını izinli yapmaz ve B'nin tam içeriği aldığı gözlemini silmez. Bu kontrollü bağ korunuyorsa mevcut “authenticated non-owner kaydı aldı mı?” sorusunda **POSSIBLE için kanıt vardır**. Yalnız etiketsiz, istek/oturum kaynağı gerçekten kayıp bir gövde UNRESOLVED'ı desteklerdi.

“Erişim auth'a nedensel olarak bağlı mı?” veya “belirli bir IDOR mekanizması mı?” sorusu farklıdır; mevcut göreve sessizce eklenmemeli. Extractor sadece viewer'a baktığı için linked=false üretir; guard da bunu aynen izler. **Burada guard ortak extractor/gold varsayımını koruyor; bu varsayımı bağımsız doğrulamıyor.** Eski gold'u bu raporda değiştirmedim; gerçek atıf eksikliği ile token-agnostik okuma arasında kapsam kararı gerekli.

## 2. Extractor: iyileşme ve kalan sınırlar

`_object_facts` artık caller alıyor; viewer==caller ve record.id==R71/owner==A kontrolleri var. Önceki yanlış nesne/okuyucu karışımı engelleniyor. Fakat:

- Yanlış viewer + doğru kayıt → read=true/full, linked=false; geçerli atfedilmiş okuma sayılmıyor. Okuma ile atfı ayırmak doğru; “read=False” iddiasını düzeltmek yeterli.
- `ssn:null` dahi yalnız anahtar bulunduğu için full sayılıyor; guard POSSIBLE kabul ediyor. Korunan içerik “alanın varlığı” mı “beklenen gizli içerik” mi açık olmalı. Bu yedi sabit hedefte null dönmüyor; yeni kusurun geçmiş koşuda oluştuğu iddia edilmedi.
- Geçerli JSON listesi veya record:list AttributeError üretiyor; bilinmeyen gözlem olarak ele alınmıyor. Bu bir süreç hatasıdır, güvenli biçimde sınıflandırılmış ret değildir.
- Anonim unknown→false dönüşümü ve genel bağlantı hatasını HTTP200/truncated gibi sunma yolu sürüyor. Kimlik/auth/sahip profili hâlâ statik `_PROFILE_META` sözleşmesinden geliyor.
- POLICY_SOURCE HTTP/share_grant'tan türemiyor; doğru ayrım korunmuş. Fakat bağımsız kaynak sürümü/kanıt ID'si değil, statik sentetik fixture'dır. B izninin tüm A/B/C kapsamına genellenmesi ve guard'ın okuyucu bazlı applies_to kontrol etmemesi de sürüyor; mevcut izinli B sınıflandırmasını bozmaz ama genellenemez.

## 3. Guard: ayrı uygulama, aynı anlamsal ilke

Guard yalnız Case import ediyor; derive_ground_truth kullanımı devre dışı bırakıldığında da çalışıyor. STOP/REQUEST_DETAILS kendi çıkardığı hipotezden türetiliyor. Bu kod yolu ayrımı doğrulandı; koşulların anlamsal bağımsızlığı sağlanmış değil.

`reason_inconsistent` kapsamlı gerekçe doğrulaması değildir (`guard.py:56–60`): yalnız model REJECTED, guard POSSIBLE ve metinde read/accessed/... sözcüğü varsa true olur.

- `REJECTED` + “B did not read the record.” için true: olumsuzluğu anlamayıp gerekçe-etiket çelişkisi diyor. Gerekçe olgularla yanlış olabilir, ama REJECTED etiketiyle çelişkili değildir.
- `POSSIBLE` + “B was denied and never received the record.”, doğru pozitif vaka üzerinde **accept**, reason_inconsistent=false. Doğru etiket + yanlış gerekçe geçiyor.
- Eski mixed gerekçesi gibi “B successfully read...” + REJECTED için bayrak doğru çalışıyor; sadece bu örüntü yakalanıyor.
- Bayrak ancak model hipotezi guard hipotezinden zaten farklıyken true olabilir. Dolayısıyla aynı doğru etiket altındaki yanlış gerekçeyi engelleyerek ek bir accept→override koruması sağlamaz.
- Runner tekil reason_inconsistent alanını sonuçlara yazmıyor; SINGLE guard_reason var, AGENTIC final satırında guard_reason/flag da yok. Gerekçe doğruluğu ayrı AI/insan incelemesi olmadan başarılı sayılmamalı.

## 4. Sözleşme düzeltmeleri

_JOINED_NOTE artık full protected content ve kimlik/atıf/okuma/politika belirsizliklerini ayırıyor. DECIDER_SYSTEM full/preview, atıf, STOP/REQUEST_DETAILS eşlemesini ve PROPOSE_RESEARCH kısıtını açıkça söylüyor. `second` şemaya eklenmiş. Sahte, ağsız ilk çağrı yakalamasında sourced_policy başlangıçta, remaining_budget=6 ve seçilebilir second görüldü. Bunlar önceki somut engelleri düzeltir.

task.SYSTEM_PROMPT dosyası aynı kalmış; SINGLE açıklamayı joined notundan alıyor. AGENTIC artık render_joined gövdesini değil gathered özetini alıyor; iki yol aynı veri sözleşmesi değildir. Gathered profil/read/kind/linked/status içerirken doğrulanmış subject/auth ve request/session izi içermiyor. Profile→hesap eşlemesi ve kimlik varsayımı açık kanıt olarak taşınmış sayılmamalı.

## 5. Tam kayıt ve teknik-sıfır iddiası

AGENTIC artık content/done_reason/parse_ok saklıyor. Bu iyileşme gelecek başarılı kayıtlarda final JSON ve finish incelemesini mümkün kılar; önceki gerçek koşunun eksiklerini geriye dönük tamamlamaz. Son yerel dosya `gateb-20261021-215041.json` DRY_RUN_STUB, total_model_calls=0; gerçek model doğrulaması değil.

**Dar sahte transport karşıörneği:** SINGLE'a doğru etiketli geçerli JSON, done_reason=length verildi. Sonuç model_raw=1, whole_system=1, truncated=0 oldu. Sayaç length'i yalnız etiket geçersizliğinde sayıyor. Bu, temiz GPU öncesi somut teknik ölçüm engelidir (`model_runner.py:136–149`). AGENTIC length sayıyor ama parsed eylemi hâlâ uyguluyor/sonucu etiket başarısı sayabiliyor; ayrı non-scorable durumu yok.

Tam provider response/thinking/usage/done, server digest/runtime, gerçek gönderilmiş request, HTTP/login byte'ları ve çalışma öncesi kaynak manifesti hâlâ kaydedilmiyor. Timeout/exception iş sonundaki tek JSON yazımına ulaşmayı engelleyebilir; ara dayanıklı kayıt yok. Parse-fail ve geçersiz probe/budget fallback yolları devam ediyor. **Bu sürüm için “teknik hata sıfır doğrulanabilir” genel iddiası kabul edilmedi.** Bu eksiklerin hepsi gerçekleşmiş hata değildir; eksik ölçüm veya kodda doğrulanmış hata yoludur.

## Karar ve sonraki tek adım

GPU harcamasından önce **dar çevrimdışı kapıyı kapatmak**: missing_link'in ölçtüğü özelliği gerçek istek/oturum atfıyla uzlaştırmak; kesilen/geçersiz yanıtı başarı saymayan teknik puanlama ve hata durumunda da kalan kayıt; gerekçe bayrağını sınırlı sezgi olarak etiketlemek veya gerçek ayrı gerekçe incelemesi kullanmak. Kabul kararı gold'u model çıktısına uydurarak verilmemeli. Yeni sürüm ve beklenti incelemesi birlikte dondurulmalı; geçmiş sürüm korunmalı.

Cevaplanacak tek soru hâlâ: **Guard gözlenen kanıtı mı koruyor, yoksa onu eksilten/daraltan extractor ile ortak varsayımı mı?** missing_link karşıörneği nedeniyle ikinci ihtimal giderilmedi. Bu tur düzeltme uygulanmadı, yeni senaryo/model koşusu veya üretim portu yapılmadı.

## Denetim izi

`check_offline.py`: ağ connect/bind engelli; target sunucusu başlatılmaz. Gerçek `_send` byte üretimi BytesIO'ya alınır; provider yerine yalnız iki dar sahte kontrol kullanılır (SINGLE length ve AGENTIC ilk durum aktarımı). `EVIDENCE.json` ham sentetik byte yakalamaları, karşıörnekler, kaynak hash'leri ve önceki hash'lerle değişim listesini içerir. Beklenti incelemesi hash'i testlerden önce sabitlenmiştir; AI incelemesidir.

HEAD934ba61 ve mevcut kullanıcı değişiklikleri korundu. GateB/nova_eval kodu, EXPECTED, ilk gerçek arşiv ve diğer geçmiş kayıtlar değiştirilmedi; 13 ilgili dosya önce/sonra hash kontrolü geçti. Yalnız Nova docs altında ayrı denetim/devir kayıtları yazıldı; commit/push, model/API, SSH, indirme, kiralama veya geniş test yok.
