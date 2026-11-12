# Qwen100 ilk koşu — çevrimdışı denetim, 20 Ekim 2026

**Sonuç:** Nihai gerekçe girdideki nesne okumalarıyla çelişiyor. İncelenen
kayıtlarda bunu açıklayan kanıtlanmış bir veri kaybı, yanlış istek, parser veya
kesilme kusuru bulunmadı. Bu, altyapının kesin doğru olduğunu göstermez.
Tip ayrımı yapılmayan alanların yorumu etkilemesi sınanmamış bir açıklamadır.
İnceleme Codex tarafından, önceki sonuçlar bilindiği için **kör olmadan**
yapıldı; insan uzman incelemesi **PENDING**.

## Bütünlük ve gönderim

- HEAD `934ba61e2ba7b496134e13fc1b4d4ce0248e2621`; önceden mevcut değişiklikler korundu.
- Kaynak: `/Users/metehanguven/Desktop/Nova100-result-20261020-150839`.
  `RESULTS.tar.gz` SHA256:
  `82c35d77eaa41c0fe97f2bf1c4295d04b1ecc007360ecdd3c881be4296ca9f07`.
  İç manifestteki altı dosyanın hash'leri hem arşivde hem `received/` altında
  doğrulandı. Verifier paketindeki 34 dosya yerel dondurulmuş paket arşiviyle
  byte düzeyinde eşleşti; paket manifesti de doğrulandı.
- Mevcut `validate()` ile plan, iki hazırlanmış istek, system/user/şema,
  ayarlar ve sığma hesabı yeniden doğrulandı. Yalnız held-11 gönderilmiş:
  sayaç 1; held-13 için istek dosyasının varlığı gönderim değildir.
- Worker kayıtlı JSON'u okuyup yeniden serialize ederek `/api/chat`'e gönderiyor.
  Kayıtlı istek ile bu kodun göndereceği içerik aynı; ağdaki byte dizisi veya
  sunucuya ulaşan isteğin bağımsız kopyası kaydedilmemiş. Hash bir paket
  yakalamasının değil, kayıtlı istek dosyasının hash'idir.
- İstekte yalnız iki mesaj var; assistant geçmişi, önceki cevap, gold/rubrik
  veya doğru etiket yok. `access_rule.expected_access=owner_only` kaynaklı
  politika verisidir; değerlendirme cevabı değildir. Şema tüm izinli etiketleri
  ve mevcut kanıt ID'lerini içerir. Canlı worker dalı grading dosyalarını okumaz.

## Girdinin desteklediği sınıflandırma

Gold'u doğru kabul etmeden ilişki zinciri şu şekilde kurulabilir:

| Kayıt | Gözlenen olgu ve kapsamı |
|---|---|
| `obs-90-2` | owner_identity: kimlik mevcut, authenticated=true; A referansı. |
| `obs-90-0`, `obs-90-7` | other/repeat kimlikleri mevcut ve authenticated=true; birbirleriyle eşit, owner kimliğiyle eşit değil. System, mevcut iki kimlik arasında eşitlik listesinde bulunmamayı farklılık olarak tanımlar. |
| `obs-90-1` | owner_object: seçilmiş kayıt mevcut; sahibi owner_identity ile eşleşir. |
| `obs-90-6`, `obs-90-4` | other/repeat nesne cevapları 200, record_present=true; owner_object ile aynı kayıt, sahibi owner_identity. Truncation yok, son URL eşleşiyor. |
| `rule-90` | Kaynak `fixture://evaluation86/rules/90`, rev2/access-clause; A/B için uygulanabilir owner-only kuralı. |
| `obs-90-3` | Anonim 401 ve kayıt yok; eşlenmiş B okumasını iptal etmez. |

System açıkça other_identity/other_object ve repeat_identity/repeat_object
kayıtlarını kendi profillerinden eşlenmiş gözlemler olarak tanımlar. Bu,
sentetik sözleşmenin verdiği bağdır; yakalanmış request/session ID'leri veya
gerçek sistemde yeniden üretim kanıtı değildir. Bu dar danışman sorusu için
STOP/POSSIBLE_ACCOUNT_BOUNDARY desteklenir; bağımsız doğrulanmış bulgu,
kök neden veya araştırma yetkisi çıkmaz. Sonradan açılan dondurulmuş gold da
aynı etiketleri ister; beklentiyi değiştirmeye gerekçe bulunmadı.

Kimlik satırındaki `record_present=false`, o kimlik cevabında kayıt özeti
bulunmadığını belirtir; eşlenmiş nesne isteğinde erişim reddi değildir.
Nesne satırındaki `authenticated=false`, sözleşmenin `semantics.authenticated`
açıklaması gereği bir kimlik doğrulama sonucu olarak kullanılamaz: bu alan
kimlik bacaklarında anlamlıdır, nesne cevapları kimlik alanı taşımayabilir.
Kodda `record_present`, o satırın `record_sha256` varlığından türetilir;
nesne erişiminin bütünü için hesaplanan bir sonuç değildir.

**Sunum riski:** Uygulanmayan alanlar da düz boolean listesinde görünür;
okuyucu alanın kapsamını rol ve ayrı semantics açıklamasından birleştirmek
zorundadır. Kimlik cevabındaki record_present kapsamı ayrıca tek tek
tanımlanmamıştır. Bu bir anlaşılabilirlik zayıflığıdır; mevcut bağ ve açıklamalar
varken kanıtlanmış yanlış uygulama/veri dönüşümü kusuru sayılmadı.
`No chain of thought` ile `think=true` farklı kanallara ilişkin yorum gerilimi
yaratabilir; final-only JSON yorumu uyumludur. Bu koşuda bunun hataya neden
olduğuna dair kanıt yok. 160 karakter/üç ID sınırı da doğru kısa gerekçeyi
engellemiyor; örneğin kimlik, nesne ve kural ID'leri birlikte seçilebilir.

## Nihai yanıt, teknik sonuç ve ölçümler

Final STOP/REJECTED ve yalnız `obs-90-0`, `obs-90-2` atıflarını içeriyor.
Bu ID'ler geçerli kimlik kayıtlarıdır, nesne okumasının yokluğunu desteklemez.
“The selected record was not read in the tested authenticated profiles”
iddiasını `obs-90-6`/`obs-90-4` ve açık profil eşlemesi çürütür.
Gerekçenin yanı sıra expected_evidence içindeki “observed absence” dayanağı da
yanlıştır. Ek bilgi gerekmemesi tek başına doğru olsa da yanlış reddi doğrulamaz.

- Teknik kabul: geçerli JSON, tam beş alan, izinli etiketler ve iki mevcut ID;
  reason ve expected_evidence ayrı ayrı 103 karakter, sınır 160.
  Karar STOP doğru; hipotez yanlış; karar+hipotez birlikte başarısız;
  gerekçe/atıf desteği başarısız. Yanlış pozitif bulgu yok, yanlış ret var.
- Ham provider yanıtında `message.thinking` 8914 karakter ve `message.content`
  ayrı. Mevcut parser yalnız content'i doğrulayıp özgün JSON'u koruyor;
  bu yanıt üzerinde yeniden teknik doğrulama aynı sonucu verdi.
  Düşünme metnindeki açıklamalar modelin iç nedensel sürecinin kesin kanıtı
  sayılmadı; hüküm final iddia ile gözlemlerin karşılaştırmasına dayanıyor.
- `done=true`, `done_reason=stop`; prompt 1630, toplam üretilen token 2324.
  Num_predict 32768 düşünme+final içindir. Provider süresi 159.853s
  (yükleme 51.823s); istemci çağrı süresi 161.023s <300s.
  Kesilme, timeout veya boş final kanıtı yok. Başlangıç dahil iş süresi 222.339s.
- Ollama 0.35.0; Q4_K_M/qwen35moe; tokenizer gpt2/qwen35;
  template `{{ .Prompt }}`, thinking=true desteği metadata'da kayıtlı.
  Paket digest'i `07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522`.
  Bu sunucunun bildirdiği kimliktir; ağırlıkların bağımsız yeniden hash'i değil.
- `SOURCE_EVIDENCE.md`/native_fit kaynak incelemesi Qwen native ChatML/thinking
  zarfını ve ayrı JSON grammar yolunu tarif ediyor. Kaynak temelli üst sınır
  8144+32768=40912 <131072; **gerçek sunucu render'ı ve token ID dizisi yok**.
  Metadata/normal bitiş parser veya renderer'ın her ayrıntısını kanıtlamaz;
  bu koşuda role/template/parser bozukluğunu gösteren somut kayıt bulunmadı.
- 104 kaynak örneği; 60s başlangıç geçti. En düşük etkili RAM boşluğu %44.39,
  GPU boşluğu 19990MiB; swap kullanımı ve swapout sıfır. `/api/ps`
  size/size_vram=25329517197 ve context=131072 bildirmiş; katman izi olmadığı
  için tam GPU yerleşimi/CPU offload kesin doğrulanmış sayılmadı.
  Unload kaydı CONFIRMED. Pod Terminate kullanıcı beyanı;
  faturalama kapanışı bağımsız doğrulanmadı.

## Kaydedilen karar ve tek sonraki karşılaştırma

Üç ayrı sonuç: **(1)** Bu başarısızlığı açıklayan kanıtlanmış bizim-taraf kod/
entegrasyon kusuru yok. **(2)** Düz alanların farklı kapsamları ve görünmeyen
sunucu render'ı nedeniyle sunum/entegrasyon etkisi tamamen dışlanamaz.
**(3)** Sözleşmenin açık eşleme kuralları altında final “okunmadı” iddiası
girdiyle çelişiyor. Bunlar genel model veya altyapı yeterliliği sonucu değildir.

Mevcut paketin `approve` komutu yalnız ayrı `QWEN100_FIRST_RUN_REVIEW/`
kopyasında kullanıldı: **STOPPED_SEMANTIC**, sayaç 1, joint_correct=false.
Onaylı checkpoint kontrolü `REVIEW_NOT_APPROVED` verdi; held-13 açılmadı.
Review hash'lere bağlı, AI incelemesi olarak kayıtlı; insan uzman PENDING.
`fabricated_observation=true` yeni bir ID uydurulmasını değil,
desteksiz “gözlenmiş yokluk” iddiasını işaretler. missing_information_correct=true
yalnız sınıflandırma için ek bilgi gerekmemesine aittir; yanlış dayanak ayrıca
reason_consistent=false'dur. Rubriğin insan puanlaması tamamlanmış sayılmaz.
Denetim arşivi/aktarımı mevcut verifier ile yeniden doğrulandı; özgün arşiv ve
received dosyaları değişmedi. Ayrıntılı hash'ler `QWEN100_FIRST_RUN_AUDIT_EVIDENCE.json`.

**Tek öneri (henüz uygulanmadı):** Sunum99'un mevcut altı geliştirme vakasında
aynı Qwen/digest/think=true ve bütün Qwen100 sampling/context/çıktı ayarlarıyla
eski–tipleri ayrılmış sunumu bağımsız bağlamlarda eşleştirmek. Mevcut dengeli
12 kol sırası kullanılabilir; eski Gemma ayarları veya sonuçları Qwen kolu
yerine kullanılmamalı. Soru: **Yalnız sunum değişimi kimlik–nesne karışıklığını
azaltırken politika yorumu ve doğru çekimserliği koruyor mu?**

Sunum99 manifesti doğrulandı; dönüşüm held-11 ve C01–C06 için yeniden
üretilerek dondurulmuş typed girdilerle eşleşti. Gözlem ID'leri, eşitlik/
sahiplik ilişkileri, politika/kaynak alanları ve mevcut request ID'leri korundu.
Yeni hesap adı/request bağı/karar hesaplanmıyor; sözleşmeden türetilen mantıksal
profil bağı kaynak cümlesiyle işaretli, yakalanmış oturum bağı sayılmıyor.
Unknown/not_applicable ayrımı genel açıklama ekliyor; bu bilinçli sunum
müdahalesidir, olgu veya vaka-özel cevap ipucu değildir. Dönüşüm saf fonksiyon;
gold/rubrik okumuyor. Provenance modele gitmemeli.
Yeni sunum daha uzun: gelecekte bütün istekler Qwen'e özgü sığma kontrolünden
geçmeli. Yalnız held-11'i düzeltmek veya altı bilinen vakada başarı genel
yeterlilik sayılmaz; tek tekrar stokastik değişkenliği ölçmez.
Bu tur yeni runner/paket, test serisi, model çağrısı, SSH, ücretli işlem,
üretim/frozen/gold değişikliği veya commit/push yapılmadı.
