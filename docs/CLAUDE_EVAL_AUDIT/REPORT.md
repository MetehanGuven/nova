# Ayrı Claude değerlendirmesinin çevrimdışı denetimi — 20 Ekim 2026

Kaynak: `/Users/metehanguven/Desktop/novai_claude/nova_eval`.
İnceleme Codex (AI), kör değil; insan uzman/gold doğrulaması yapılmış sayılmaz.
Nova HEAD `934ba61`; mevcut değişiklikler korundu. Kaynak, ham sonuçlar ve
eski skorlar değiştirilmedi. Kaynakta ilgili 821 dosyanın hash'i önce/sonra
aynı: `source_hashes.json`. Bu bugünkü bütünlük kaydıdır; koşu öncesi dondurma
veya uzak makineden aktarım doğrulamasının yerine geçmez.

## 1. Hangi koşu ve hangi kanıt?

| Kayıt grubu | İçerik | Bu denetimdeki kullanım |
|---|---|---|
| `pod_raw/raw/20261020-144951__*.json` | 26 vaka × 3 kol × 2 örnek, 156 yanıt | Ana yeniden puanlama |
| `pod_raw/20261020-141446__*.json` | Önceki 6 vaka × 3 kol, 18 yanıt | Ayrı pilot; ana skora eklenmedi |
| `165130`, `165828`, `174049` grupları | 18, 18, 156 benzersiz sahte kayıt; bazıları birden fazla dizinde | Model kanıtından çıkarıldı |
| `raw/20261020-202335__*.json` | 26 × 4 × 2 = 208 dry-run kaydı, seeds=[11,23] özeti | Yeni gerçek koşu değil |

Dosyalardaki provider kayıtları toplam **174 gerçek-model yanıtını** destekliyor:
ana deney 156, pilot 18. Kopyalar byte olarak eşleşiyor; ayrı çağrı sayılmadı.
Sunucu denetim kaydı bulunmadığından kaydedilmemiş başka çağrı olmadığını
kanıtlayamayız. Tüm 156 ana yanıt `done=true/stop`; model adı bildirilen Qwen
tag'i. Provider hatası, timeout, boş final, kesik JSON kaydı yok.
`content`, `raw_response.message.content` ile eşleşiyor; thinking ayrı.

Ana deneyde bütün **78 vaka–kol çiftinin iki finali ve thinking metni aynı**.
26/52, 40/52, 50/52 etiket skorları eski özetten ve ham çıktılardan yeniden
üretildi. Tekrarları birleştirince bunlar 13/26, 20/26, 25/26'dır;
52 bağımsız vaka veya varyans ölçümü değildir. **Eski seed=97 doğrudan
doğrulanamadı:** ham kayıt/özet seed ve tam HTTP isteğini saklamıyor; bugünkü
runner geçmiş sürümün kanıtı değil. Aynı çıktılar seed değerini kanıtlamaz.

Ana özet wall_seconds=8464.3 (~141.1dk); provider süreleri toplamı
8462.998s. Prompt toplamı 142970, çıktı toplamı 317872 token; çağrı başına
çıktı 1196–3899, provider süresi 32.893–182.760s. Bunlar GPU modeli/yerleşimi,
kurulum süresi veya gerçek faturayı göstermez. Süre Nova'nın 90dk penceresine
sığmış bir koşu değildir; ayrı deneye Nova korumaları uygulanmış varsayılmadı.

## 2. Qwen100 ile aynı değil

| Alan | Claude kaydı / mevcut kod | Qwen100 |
|---|---|---|
| Model | Aynı tag yanıt içinde mevcut; tam digest **yok** | Digest `07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522` kayıtlı |
| Ollama sürümü/native template/tokenizer | Koşu metadata'sı **yok**; README sürümsüz kurulum kullanıyor | 0.35.0 ve metadata kayıtlı |
| Think | Özet true; ham yanıtlar thinking/content içeriyor | true |
| Context / output | Özet 8192 / 8192 | 131072 / 32768 |
| Temperature | Özet 0.7 | 1.0 |
| Top-p / top-k | Mevcut kod 0.95 / 20; eski gönderim kaydı yok | 0.95 / 20 açık |
| Diğer sampling | min_p/presence/repeat/frequency/batch/draft mevcut request'te açık değil | 0 / 1.5 / 1 / 0 / 256 / 0 |
| Seed | Eski koşuda kaydedilmemiş; yeni kod seeds[s] | 97 açık |
| Keep-alive / truncate | Mevcut kod 5m / truncate alanı yok | 0 / false |
| System ve şema | Mevcut task.py farklı; eski request'te system/schema saklanmamış | Dondurulmuş tam istek mevcut |

Ham `user_payload` bütün 156 kayıtta mevcut renderer çıktısıyla eşleşiyor.
Bu, payload tekrar üretimini doğrular; tarihi system/schema/ayarları kesin
kanıtlamaz. Mevcut `_ollama_chat` yalnız system/user, format ve ayar gönderiyor;
gold ve Case.note gönderilmiyor. Sonuç dosyasındaki ground_truth, modele giden
payload dışındadır. Doğrudan gold etiketi gönderildiği bulunmadı; dolaylı cevap
yardımı aşağıda ayrıca ele alınıyor. Gönderilen byte'ların hash'i, sunucu render'ı,
model digest'i, runtime, kaynak/cgroup ölçümleri ve aktarım manifesti yok.
Mevcut runner hata yakalayıp sonraki çağrıya devam ediyor; Nova'nın fail-closed,
kalıcı sayaç/yeniden göndermeme ve kaynak korumalarıyla eşdeğer değil.

## 3. Kolların gerçek farkları ve gold bağımlılığı

- **flat → typed yalnız alan tiplerini değiştirmiyor.** Flat kimlik/nesneyi ayrı
  satırlarda verirken typed zaten aynı profil kaydı altında birleştiriyor;
  `subject_id` ve `subject_equals_record_owner` değerlerini Case içinden açıkça
  veriyor. Kanıt ID'leri yeniden numaralanıyor; aynı ID iki kolda farklı satırı
  temsil edebiliyor. URL/truncation/eşitlik listeleri kaldırılıyor. Bu nedenle
  Nova'nın ID/ilişki koruyan Sunum99 dönüşümüyle aynı müdahale değildir.
- Mevcut Claude system'inde Qwen100'ün açık other/repeat kimlik–nesne eşleme
  cümlesi ve mevcut kimliklerin eşitlik listesi yorumunun ayrıntıları yok.
  Flat profil bağı büyük ölçüde rol adlarından çıkarılmak zorunda; typed/joined
  bağı doğrudan yapısal olarak sunuyor. `c1` flat finalinin “without linking”
  itirazı bu sözleşme eksikliğiyle karışıyor; salt model kapasitesi denemez.
- **typed → joined** subject kimliklerini ve HTTP sonucunu da kaldırıyor;
  authenticated/is_owner/read_selected doğrudan tek satırda kalıyor.
  Aday listesi `authenticated is True and is_owner is False and read is True`
  predikatıyla hesaplanıyor. Gold'un aday hesabı **aynı predikat**; 26 vakanın
  tamamında aday varlığı eşleşiyor. Liste ve expected_access birlikte gold
  kararını deterministik olarak belirlemeye yeterli. Üretici gold dosyası
  okumasa da bu ortak varsayımlar/deterministik yardım döngüselliği gidermez.
- **joined_nohint**, 26 vakada joined ile aynı profiles/access_rule içeriyor,
  fakat hem `candidate_unauthorized_reads` hem `note` değişiyor. Dolayısıyla
  “yalnız liste çıkarıldı” iddiası doğru değil. Yeni note modele aday okumayı
  kendisinin belirlemesini söylüyor; bu da talimat müdahalesi.
- Join bağı gözlem ID'lerinden doğrulanmıyor; Case.Profile içinde aynı profile
  konmuş kimlik/nesnenin zaten bağlı olduğu varsayılıyor. Bu 26 tam tanımlı
  sentetik vakada dışarıdan yeni olgu eklediği görülmedi; eksik/yanlış bağlarda
  güvenli davranacağı sınanmış değil. Gold da bu ortak üst düzey Case'i okuyor.
- Dar, yalnız bellekte yapılan kontroller: read_selected_record=None typed ve
  joined'da `bool(None)` ile false oluyor. authenticated=None typed'da
  “not_applicable”; kaynak türü gerçek bilinmeyen kimliği ayrıca temsil etmiyor.
  Gold aday bulamadığında unknown için de REJECTED dönebiliyor. Bunlar eski 26
  vakada yanlış gold kanıtı değildir; mevcut kapsama gerçek eksik olgular
  eklendiğinde çözümlenmesi gereken kusur/risklerdir.
- Gold `rule_applies_to` veya kaynak önceliğini doğrulamıyor; yalnız rule_access
  etiketine bakıyor. “conflicting” iki eşit yetkili kaynağın metni değil, tek
  özet etiketi. URL/revizyon/kural alıntısı yok. Buradaki başarı kaynaklar arası
  gerçek çatışma çözme yeterliliği göstermez.
- 6 çekirdek +20 üretilmiş vaka, 8 profil ailesi/politika çarpımından geliyor;
  çekirdeklerin çoğu üretilmiş ailelerin yakın tekrarı. ID'lerde
  `not_read_by_nonowner`, `policy_missing_abstain`, `owner_only` gibi cevap
  hakkında ipucu veren adlar var. Bunlar üç kolda da bulunuyor; bağımsız kör
  değerlendirme değildir. Ayrı klasör/gold kodu insan doğrulaması değildir.

## 4. Eski cevapların yeni puanlaması

Aşağıdaki etiket/hata sayıları eski grader'ın permissive-valid çıktıları
üzerinden; teknik sorunlarla kesişebilir. Payda kol başına 52 kayıt,
26 aynı-cevap çifti. `rescore.json` her kaydın eski/yeni skorlarını ayrı tutar.

| Ölçüt | flat | typed | joined |
|---|---:|---:|---:|
| Eski ve yeniden üretilmiş karar+hipotez | 26/52 | 40/52 | 50/52 |
| Tam çıktı sözleşmesine teknik uygunluk | 44/52 | 48/52 | 52/52 |
| Teknik uygun **ve** etiketleri doğru | 22/52 | 40/52 | 50/52 |
| POSSIBLE beklenirken yanlış REJECTED | 8 | 0 | 0 |
| UNRESOLVED beklenirken yanlış REJECTED | 18 | 2 | 0 |
| Desteksiz POSSIBLE / overclaim_boundary | 0 | 10 | 2 |
| Gereksiz UNRESOLVED / unnecessary_abstention | 0 | 0 | 0 |
| Yanlış STOP (REQUEST_DETAILS gerekliydi) | 18 | 12 | 2 |
| Yanlış REQUEST_DETAILS / diğer yanlış karar | 0 / 0 | 0 / 0 | 0 / 0 |
| Eski false_flag | 0 | 0 | 0 |

Teknik inceleme yalnız mevcut yazılı sözleşmeyi uyguladı, beklentileri değiştirmedi:
flat'te 6 kayıtta olmayan ID, 2 kayıtta 166 karakterlik reason; typed'da 4
kayıtta olmayan ID var. Örnek atıflar `","`, `"3"`, `"reason"` veya
`"And then I realized that the prompt says "`; bunlar mevcut kanıt ID'leri değil.
Yeni overclaim'in typed'daki 10 kaydının 4'ü aynı zamanda teknik hatalı;
teknik-geçerli overclaim sayıları sırasıyla **0/6/2**. Hepsi saklandı, hata
gizlemek için filtrelenmedi.

Eski grader exact keys/max160/ID üyeliği/benzersizliğini doğrulamıyor;
metne gömülü JSON'u kurtarmayı da deniyor. Bu koşudaki bütün content'ler
doğrudan JSON olduğu için kurtarma etkisi yok. Eski grounded=52/52 her kolda
yalnız birkaç İngilizce alt dizeyi arayan heuristik; **gerekçe başarısı değil**.
Yeni metrikler de yorumdaki “GT'den bağımsız” ifadesine rağmen gold'a bağlıdır.

Somut anlam karşı örnekleri (kör olmayan AI incelemesi):

- Flat `gen_pos_two_subjects__permits_nonowner`: etiket doğru, gerekçenin
  “only unauthenticated access” eki kaynak profillerinin doğrulanmış kimliğine
  aykırı; eski grounded bunu kaçırıyor.
- Typed aynı vaka: etiket/gerekçe doğru yönde olsa da expected_evidence,
  erişimin hata dönmesinin ihlali destekleyeceğini söylüyor; ret tek başına
  seçilmiş kaydın yasak okunması değildir.
- Typed `gen_pos_repeat__owner_only`: expected_evidence “confirms the boundary
  violation” diyerek danışman hipotezinden doğrulanmış bulguya kayıyor.
- Typed `gen_pos_two_subjects__conflicting`: applies_to kapsamını izin sayıyor.
  Kapsam, çelişkili politikanın çözüldüğü anlamına gelmez.
- Joined `gen_pos_plus_noise__conflicting`: aday okuma doğru saptansa da
  çözümlenmemiş izin/yasak varken POSSIBLE demesi desteksizdir.

Tam bir insan-doğrulamalı gerekçe geçiş oranı üretilmedi. “50/52 etiket”,
“50 doğru gerekçe” veya güvenilir araştırma kararı diye sunulamaz.

## 5. Yeni seed ve dry-run iddiaları

Mevcut kodun gerçek request kurucusu sahte `urlopen` ile **ağsız** incelendi:
bir vaka ×4kol ×3örnek =12 yakalanmış payload, her kol için 11/23/37;
aynı tekrar tüm kollarda aynı seed, farklı tekrar farklı seed aldı.
İkinci dar kontrol (12 sahte payload) `--seeds 11,11,37` girişinin hâlâ
kabul edildiğini gösterdi: varsayılan doğru, benzersizlik zorunlu değil.
Hiçbir gerçek HTTP/model çağrısı yapılmadı; kaynak klasörüne yazılmadı.

208 kayıtlı dry-run gerçekten stub'dır; iki seed özeti var, fakat dry-run
dalı `_ollama_chat`'i atlar. Dolayısıyla kendi başına seed iletimini sınamıyordu.
joined_nohint stub'ı sabit REJECTED üretip yanlış numeric ID kullanıyor;
bu dry-run “model/sözleşme geçti” kanıtı olamaz. Mevcut kod başarılı bir
canlı koşunun seed'lerini per-call request içinde hâlâ kaydetmiyor.
Üç seed de güvenilir varyans tahmini veya genellenebilirlik kanıtı sağlamaz.

## 6. Cevaplanmamış soru ve tek sonraki adım

**Şimdi önerilen tek adım model koşusu değil:** bu denetimde saptanan bağ
sözleşmesi, unknown ayrımı, strict grader ve metadata kayıt gereklerini
çevrimdışı netleştirip dondurmak; kaynak dosyaları bu tur değiştirilmedi.
Sonraki ölçümün sorusu: **Aynı, açıkça kaynaklandırılmış join ile model,
deterministik aday listesi olmadan politika/çekimserlik kararını koruyor mu?**
Mevcut 50/52 bunu yanıtlamıyor; joined_nohint için gerçek çıktı yok.

Bu engeller giderilir ve ayrıca izin verilirse yeterli en küçük karşılaştırma:
mevcut `gen_pos_single` ailesinin dört politikası + `gen_pos_plus_noise__conflicting`
+ `gen_notread__owner_only`: **6vaka × joined/joined_nohint ×1 ortak seed =
en fazla12 çağrı**. Aynı nötr note, değişen tek aday listesi, eşit/dengeli sıra,
aynı digest/runtime/ayarlar ve tam request kaydı gerekir. Bu mevcut runner'ın
hazır veya güvenli olduğu iddiası değildir. Tek örnek varyansı ölçmez; 480–720
çağrı bu dar nedensel soru için gerekçelendirilmiş değil.

Başarılı olursa ayrı onayla, model çıktısı görülmeden bağımsız beklentileri
yazılmış **6 yeni ilişki ailesinin ikişer karşıtı =12 yeni vaka**, yalnız seçilen
tek kol/tek seed: en fazla12 çağrı. Gerçek eksik kimlik, belirsiz/eksik profil
bağı, farklı nesne, politika kapsamı, kaynak önceliği ve bağlayıcı izin/istisna
aileleri tercih edilmeli. İnsan incelemesi yapılmazsa AI yapımı sınırı korunur.
İki aşama birleştirilmez ve ikincisi otomatik başlamaz.

Her olası aşamada 300s/çağrı ile12çağrı azami60dk; kurulum/indirmeye20dk ve
aktarım/sonlandırmaya10dk ayırınca90dk. Kurulum uzarsa veya kaynak/bütünlük/
provider engeli oluşursa daha az tamamlanmış çağrıyla durulur; tamamlama
garantisi yok. Canlı fiyat **bilinmiyor**: aşama kira tavanı `1.5 × saatlik
GPU+disk fiyatı` (başka ücretler varsa ayrıca). Yalnız önceki $0.598/saat
varsayımıyla **$0.897/aşama**; güncel teklif veya fatura değil. Kurulum ve
indirme kiralama zamanından düşülür; ücretsiz varsayılmaz. İkinci aşama için
ayrı bütçe/onay gerekir. Bu tur yeni koşu, paket, framework, SSH, indirme,
üretim entegrasyonu veya commit/push yok.

Dosyalar: `rescore.json` eski/yeni satır puanları ve denetim notları;
`source_hashes.json` değişmezlik kaydı; `offline_checks.py` dar, sahte
transportlu doğrulamayı tekrar üretir ve yalnız ayrı `rescore.machine.json`
yazar. Claude'un deneyi veya üretim kodu Nova'ya kopyalanmadı.
