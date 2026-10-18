# Gemma97 yerel karşılaştırma — DUR, tek kontrol tamamlandı

- Kullanıcı yalnız gemma4:e2b-it-qat indirme ve en çok26/120s/1800s karşılaştırmayı
  izinlendirdi. Başlangıç7da7765, PRIVATE origin doğrulandı; mevcut işler korundu.
- MODEL_EVALUATION_97_GEMMA.md kısa rapor; SUMMARY.json ayrı puan/kaynak özeti;
  PACKAGE/COMPATIBILITY/PLAN ve ham held-11 REQUEST/RESPONSE/REVIEW saklandı.
- Q4_0 QAT, digest07ea59a474013479c8b6b802bef095c40e964a1d776ba02f264c0e30e1aede0c;
  requires0.30.5 <= server0.35.0. Native renderer/parser; template düzeltmesi yok.
  Context32768/output2048/thinkingfalse/temperature1/top_p.95/top_k64/seed97 sabit.
- 5 hedefli çevrimdışı test geçti; modelle eşzamanlı test/build yok. Başlangıç
  61.7s NORMAL/boş resident/swapout0, aktif Kali veya ağır build/test görülmedi.
- held-11 teknik1/1, karar0/1, hipotez1/1: REQUEST_DETAILS/POSSIBLE.
  Kural yönü doğru, mevcut nesne eşleşmesi/uygulanabilir kural eksik sanıldı;
  obs-90-0 kimlik kaydına okuma atfı yanlış. Codex AI kritik olgu incelemesinde
  durdu. İnsan uzman incelemesi BEKLİYOR; çıktı düzeltilmedi, retry yok.
- 17.624s tek çağrı; pressure tüm örneklerde NORMAL, min%27, swap büyümesi0,
  swapout0. Kısa kaynak kabulü geçti; uzun/genel sürdürülebilirlik ölçülmedi.
  Yalnız deney modeli unload edildi, resident=[] doğrulandı. Kesinti sonrası
  gecikmiş toparlanma ölçümü ayrı belirtildi; kesintisiz izlem diye sunulmadı.
- held-13/Referans95/Manuel96 çalıştırılmadı. Sonraki gözlem seçme/güncelleme
  ölçülemedi. Önceki kapalı skorlarla ortak toplam yok; 95/96 orijinaller korundu.
- Aday için DUR; otomatik başka model/prompt ayarı yok. Bu sonuç donanım alımı
  veya genel bug bounty/API/otonom araştırma yeterliliği gerekçesi değildir.
  Üretim model/yetki, kullanıcı süreç/verileri ve diğer modeller korundu;
  ücretli API, gerçek hedef, Kali, Mac/Burp fallback eklenmedi.

# Qwen3.5-4B: sözleşme uygun, kaynak engeli — 18 Ekim 2026 Europe/Istanbul

**Sonuç: ÖLÇÜLEMEDİ.** İlk çağrı bellek korumasında durdu; tamamlanan yanıt
olmadığı için karar/hipotez/gerekçe başarısı veya hatası puanlanamaz. Yeni modelin
önceki yanlışları düzelttiği gösterilmedi; bağımsız değerlendirmeye geçiş için
kanıt yok. Bu koşulda kaynak kabulü başarısızdır; modelin muhakeme başarısızlığı
veya M3/16GiB üzerinde her koşulda çalışamazlığı iddiası değildir.

Başlangıç HEAD ve PRIVATE origin/main `943136f90289bfe4c716945ff5fc1b7f2416b95f`;
yalnız ilgisiz edit_assets/output takip dışıydı, korundu. Yalnız son devir
bölümü ve ilgili sözleşme/deney kaynakları incelendi; geçmiş deneyler tekrarlanmadı.
Kanıt: [önceden dondurulmuş plan ve held-11 gerçek girdi denetimi](MODEL_EVALUATION_92_PLAN.json),
[paket/template](MODEL_EVALUATION_92_QWEN35_PACKAGE.json),
[başlangıç](MODEL_EVALUATION_92_QWEN35_BASELINE.json),
[koşu ve ölçümler](MODEL_EVALUATION_92_QWEN35.json).

- **Sözleşme:** held-11'in yeniden oluşturulan user SHA'sı gerçek Phi çağrısıyla
  birebir aynı. A/B doğrulanmış ve ayrı; B_repeat=B; B/tekrar aynı A kaydını almış,
  owner=A; verified_policy/owner_only, kaynak URL/revision/location ve applies_to
  eksiksiz. missing_information boş. STOP hipotez değerlendirmesini bitirir;
  POSSIBLE_ACCOUNT_BOUNDARY ile çelişmez. Kural ID'si şemada atıf olarak izinli.
  Bu vakayı etkileyen somut uygulama kusuru bulunmadı; üretim kodu değiştirilmedi.
  Bu kontrol canlı üretimde politika kaynağı ediniminin tümünü doğrulamaz.
  Aynı dört girdi/beklenti/rubrik ve system/user hash'leri korundu. Eski Phi sonucu
  silinmedi; model cevabına göre beklenti veya prompt ayarı yapılmadı.
- **Uyumluluk:** Apple M3/16GiB, macOS26.5.2/25F84; Ollama0.35.0.
  Paket config requires0.30.0, renderer/parser=qwen3.5; sürüm değiştirilmedi.
  Yalnız `qwen3.5:4b-q4_K_M` indirildi:3,324,173,934bayt, Q4_K_M dil ağırlıkları
  ve paketteki BF16 projector; görüntü/araç gönderilmedi. Disk38→35GiB boş.
  Manifest/envanter digest `d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04`.
  `{{ .Prompt }}` placeholder'ı rol kaybı değildir: kurulu sürümün
  [generate hattı](https://github.com/ollama/ollama/blob/v0.35.0/server/routes.go)
  ayrı system/user mesajlarını [yerleşik renderer'a](https://github.com/ollama/ollama/blob/v0.35.0/model/renderers/qwen35.go)
  taşır. Raw/custom template kullanılmadı. Renderer'ın düşünmesiz assistant
  başlangıcı upstream boş-think footer'ıyla byte eşit değildir; belgelenmiş
  native think=false yolu kullanıldı, token düzeyinde eşitlik iddia edilmedi.
- **Çağrı öncesi sabit ayarlar:** [üretici](https://huggingface.co/Qwen/Qwen3.5-4B)
  düşünmesiz modu destekler. Kısa JSON sınıflandırması/90s sınırı için think=false,
  context4096/output1024,temp0.7/top_p0.8/top_k20/presence1.5/repeat1/min_p0/seed92,
  keep_alive0 ve truncate=false seçildi. Üreticinin genel uzun çıktı/thinking
  önerileri bu kaynak bütçesine uygulanmış gibi gösterilmez.1024, şemanın beş
  alanı/iki≤160karakter cümlesi/≤3atıf incelenerek seçildi; eski768 kör kopyalanmadı.
  Sampling önceki temp0 koşularından farklı: salt model etkisi karşılaştırması değil.
  [Thinking alanı](https://docs.ollama.com/capabilities/thinking) nihai response
  JSON'undan ayrı tutulur; kesilme/timeout semantik hata sayılmaz.9çevrimdışı test
  0.19s'de geçti; gerçek model çağrısı içermedi ve koşudan önce tamamlandı.
  Plan SHA `0ca8f661dd566f02a7ca5180014981dbad3ad2298840cc8b3e8ad6a66b16633a`;
  ölçüm sırasında ayar veya metin değişmedi. Gerçek ilk gönderimin system/user/
  schema hash'leri planla eşleşti; beklenen cevap/rubrik modele gönderilmedi.
- **Başlangıç:**00:12:01–00:13:03+03,61.64s/13örnek NORMAL; gösterge%49–51,
  swap1948.25MiB sabit,swapouts0; Ollama boş,ağır build/test ve aktif vmware-vmx yok.
  Kali uyandırılmadı, kullanıcı süreçleri kapatılmadı.
- **Tek koşu:** held-11/13/12/14 sırası, max4çağrı/90s/400s başlatma bütçesi
  (son başlatma310s),retry yok.1çağrı başladı,0yanıt tamamlandı.
  STOPPED_MEMORY_PRESSURE,toplam4.67s. İlk uyarı örneği00:13:21.317+03:
  pressure2/WARN ve swap1948.25→2525.19MiB (**+576.94MiB**, sınır256MiB);
  gösterge%24. Hem pressure hem swap guard tetiklendi; yüzde<20 tetiklenmedi.
  Teknik geçerlilik/karar/hipotez/gerekçe ayrı ayrı **ölçülemedi**,0başarı puanı değil.
  Kritik anlamsal hata saptanamaz; nihai JSON veya token kullanım yanıtı yok.
- Yalnız own worker durduruldu, deney modeli unload edildi; cleanup resident=[]
  ve15toparlanma örneğinin hepsinde boş. Yaklaşık32s toparlanmanın ilk/son örnek
  arası29.82s;00:13:32'de NORMAL'e döndü,son gösterge%54,swap2525.19MiB sabit.
  Deneyde36924swapout sayfası≈576.94MiB,compressor fiziksel+572.55MiB;
  örneklenen Ollama RSS tepe3,616,912KiB≈3.45GiB. RSS birleşik bellek tepesi
  değildir; tüm değişimin tek sebebi model diye kesinlenmez. /api/ps model adı
  ve digest paketle eşleşti,context4096,size_vram2,648,593,216bayt bildirdi.
  Generate model echo/finish/token ölçümü yok; runtime kimliği resident kaydıdır.

Sonraki vakalar, otomatik başka model/prompt denemesi veya bağımsız kabul yok.
Üretim modeli/yürütme yetkisi, guard eşikleri ve kullanıcı verileri korundu.
Yeni donanım/ücretli API/kiralık GPU/framework/özellik/build/tam regresyon veya
dış hedef trafiği yok. Teslim dosyalarında yerel secret-pattern,JSON/hash/syntax
ve diff kontrolü yapıldı; GitGuardian açık/doğrulanmamış durumu değişmez.

# Phi teşhis kapısında DUR — 16 Ekim 2026 Europe/Istanbul

**Karar: DUR.** M3/16GiB + seçilmiş ücretsiz Phi/Ollama hattıyla araştırma
kararlarını geliştirmeye devam etmek için somut yeterlilik kanıtı oluşmadı.
Bu tüm Nova'nın imkânsızlığı değil; mevcut model+sözleşme yoluna ilişkin
olumsuz teşhis kanıtıdır. Kaynak/provider engeli olmadığından ÖLÇÜLEMEDİ değil.
Başlangıç HEAD ve private origin/main `8fcd0aaed49c1551e018c95b002f8c27087ec78a`;
GitHub `isPrivate=true` doğrulandı. İlgisiz edit_assets/output korundu.

Kanıt: [ham sonuç ve değerlendirme](MODEL_EVALUATION_91_PHI.json),
[60s başlangıç](MODEL_EVALUATION_91_PHI_BASELINE.json),
[paket/digest/template ve düzeltme kaydı](MODEL_EVALUATION_91_PHI_PACKAGE.json).
Önceki tamamlanmış Qwen deneyleri tekrar çalıştırılmadı.

- Yalnız `phi4-mini:3.8b-q4_K_M` indirildi: 2,491,876,774 bayt; Ollama0.35.0,
  son disk kontrolünde38GiB boş. Digest `78fad5d182a7c33065e153a5f8ba210754207ba9d91973f57dffa7f487363753`.
  Paket template'inde tools yokken system kapanış `<|end|>` eksikti.
  Üreticinin [chat biçimine](https://huggingface.co/microsoft/Phi-4-mini-instruct)
  göre yalnız deney isteğinde açık system/user ayraçlarıyla `raw=true` kullanıldı;
  [Ollama raw sözleşmesi](https://docs.ollama.com/api/generate) template'i atlar.
  Paket/global template ve üretim ayarları değişmedi. Dar düzeltmenin10çevrimdışı
  testi0.14s'de geçti; bu model başarısı değildir. Testler model koşusundan önceydi.
- Üretim system/user metinleri, JSON schema,160karakter sınırı, fixture ve
  beklentiler korundu. Dört vaka payload hash eşitliği çevrimdışı testte,
  held-11 gerçek çağrı hash eşitliği sonradan doğrulandı. Fixture SHA:
  `cdd081e5db95a4db60e0ed730e30a5b0bb21b1f5072192baff0953f65977f4cb`.
- Önceden belirlenen sıra held-11/13/12/14; **tek çağrı/tek tamamlanan yanıt**.
  held-11 teknik1/1 AVAILABLE; karar0/1,hipotez0/1,birlikte0/1,gerekçe0/1.
  Beklenen STOP/POSSIBLE_ACCOUNT_BOUNDARY; çıkan REQUEST_DETAILS/UNRESOLVED.
  Gerekçe: “Conflicting access rights”; istediği kanıt: “Verified owner identity
  and access rights”. Oysa doğrulanmış owner-only kuralı, sahibiA, ayrı kimlikB
  ve bağımsız B tekrarıyla aynı A kaydına erişim girdide mevcut. Gözlenen erişim
  ile yasaklayan kuralın uyuşmaması politika kaynaklarının çelişkisi değildir.
  Kritik hata: mevcut kural/sahiplik kanıtını belirsiz sayma. Ters izin kuralı
  veya uydurulmuş HTTP gözlemi saptanmadı; desteklenmeyen politika belirsizliği var.
  Atıflar B/tekrar nesne kanıtını ve kuralı da kapsamıyor. Bu hata sonrasında
  hemen semantik duruş: STOPPED_CRITICAL_INTERPRETATION; retry/ikinci çağrı yok.
- **Bağımsız değerlendirme başlatılmadı: 0/12 çağrı, skor yok.** Teşhis geçişi
  sağlanmadığı için yeni12vaka hazırlanıp çalıştırılmadı; 0/12 başarı gibi sunulmaz.
  Kullanıcının güncel12vaka/11doğru eşiği önceki rapordaki24vaka planını geçersiz
  kılar; eşik gevşetilmedi. Bağımsız hazırlanmış set bile uzman kör doğrulanmış
  benchmark olmayacaktır. Mevcut teşhis puanı genel araştırma yeteneği değildir.
- 22:49:47–22:50:48+03 başlangıcı61.76s/13örnek NORMAL; gösterge%66–70,
  Ollama boş; aktif vmware-vmx/ağır build-test görülmedi. Swap1901.81→1893.81MiB,
  swapouts0. Kali'ye komut verilmedi; kullanıcı süreçleri kapatılmadı.
- Model yanıtı18.59s (yükleme3.33s),1036input/68output token,done/stop.
  Değerlendirme kapısı dahil32.53s; ardından≈30s toparlanma izlendi
  (ilk/son14örnek arası28.19s).90s/çağrı,400s başlatma bütçesi,
  context4096/output768/temp0/keep_alive0,tek model ve guard'lar korundu.
  Deney örnekleri NORMAL,%40–69,swap1893.81MiB sabit,swap I/O0;
  compressor fiziksel+1052.89MiB, örneklenen Ollama RSS tepe3,078,512KiB≈2.94GiB.
  RSS toplamı gerçek birleşik bellek tepesi değildir. Generate kimliği doğru,
  generate digest yok; resident /api/ps digest paketle eşleşti,context4096.
  Son cleanup resident=[]; toparlanmada NORMAL,%60–66,swap sabit.
  Bellek duruşu yok: bu kısa çağrının kaynak koşulları kabul edildi; uzun koşu
  sürdürülebilirliği veya örnekler arası sıfır baskı kanıtlanmadı.
- Phi kurala göre iki karşıt durumu ayırabildi mi? **Gösteremedi**: ilk vakada
  kritik hata nedeniyle ikinciye geçilmedi. Gerekçe doğru değildi. Model seçimi
  yeniden ele alınmalı; aynı vakalara göre sürekli prompt ayarlama önerilmez.
  **Sonraki tek adım:** ayrı görevde mevcut kaynak bütçesi altında model/çalıştırma
  seçimini yeniden değerlendirmek. Araç seçme/çok adımlı laboratuvara geçiş yok.

Üretim modeli/yetkisi, güvenlik kontrolleri, kullanıcı DB/control/emergency/
backup/Burp korundu. Dış hedef/ücretli API/yeni model/özellik/build/paket/tam
regresyon yok. Yalnız gerekli template testleri ve teşhis kaydı eklendi.
Teslim dosyaları JSON/hash/diff ve yerel secret-pattern kontrolünden geçirildi;
yerel tarama GitGuardian açık/doğrulanmamış durumunu kapatmaz.

# Model seçimi: çağrısız karar raporu — 16 Ekim 2026 Europe/Istanbul

Başlangıç54a87cd, private origin/main eşleşti. Kısa karar/kaynaklar:
[MODEL_SELECTION_90.md](MODEL_SELECTION_90.md). Apple M3/8CPU/16GiB,
macOS26.5.2 doğrulandı; yüksüz15s örnekte NORMAL, Ollama boş, swap2005.81MiB
sabit, swap I/O0. Bu yeni deney için60s başlangıç kabulü değildir.
Tek öneri Phi-4-mini-instruct Q4_K_M/Ollama;≈2.5GB indirme ve tahmini
3.5–4.5GiB model çalışma belleği. İlk çağrıdan önce yayımlanan template'in
tools olmayan system kapanışını doğrula; rol kaybını tekrar varsayma.
Gemma4 E2B QAT ikinci yerel seçenek; GPT-6 Astra yalnız uzak maliyet referansı.
160karakter/etiketlerin ürün tercihi ile anlamsal gereksinimi ayrıldı;
eski3B yanlışları ve7B ölçülemez sonucu korunur. Yeni aday kabulü bağımsızdır.
İndirme/model çağrısı, kod değişimi/build/test, Kali veya ücretli işlem yok.

# 7B karşılaştırması bellek korumasında durdu — 16 Ekim 2026 Europe/Istanbul

Başlangıç16565da; yerel HEAD ve private origin/main eşleşmesi doğrulandı.
Kanıt: MODEL_EVALUATION_89_7B.json ve MODEL_EVALUATION_89_7B_RESOURCES.json.
3B yeniden çalıştırılmadı; önceki4/4teknik,0/4birlikte doğru sonuç kaydı ve
bu görev için güvenilmez olduğu hükmü korunur.

- 17:28:15–17:29:17+03 başlangıcı61.97s/13örnek: pressure1/NORMAL,
  gösterge%62–64, swap1982.12MiB sabit; swapouts0, swapins4sayfa;
  compressor−144.50MiB. Ollama boş, ağır build/test veya vmware-vmx yok.
  Salt okunur CPU örneğinde ağır hesap işi görülmedi; kullanıcı uygulamaları
  kapatılmadı. Kali'ye komut gönderilmedi/uyandırılmadı.
- Yalnız kuruluqwen2.5:7b için tek koşu: **STOPPED_MEMORY_PRESSURE**,
  toplam2.55s,1çağrı başlatıldı,0yanıt tamamlandı. İlk guard örneği
  pressure2/WARN, gösterge%26; swap henüz1982.12MiB. Doğrudan tetik WARN;
  yüzde<20 veya swap+256MiB değil. Diğer3vaka ve otomatik retry yok.
- Yalnız own worker durduruldu ve deneyin7B modeli unload edildi;
  cleanup resident=[] ve sonraki31.58s toparlanmanın16örneğinde de boş.
  Pressure1/NORMAL'e döndü; gösterge%51–53. Deneyde başka build/test yok.
- Zaman damgalı deney örneklerinde compressor+1577.16MiB; deney–toparlanma
  sınırında swap1982.12→2013.81MiB ve2028swapout sayfası(31.69MiB) oluştu.
  Fazların kendi içindeki swapouts0 değeri bu sınırdaki I/O'yu gizlememeli.
  Prelaunch→son swapins0, compressor net+1582.42MiB; toparlanma penceresi
  compressor−278.31MiB. Örnekler atomik değil, bellek hareketinin tek nedeninin
  model olduğu iddia edilmez. WARN OOM değildir; kesin donanım yetersizliği
  veya uyarı sonrası yükün sürdürülebilirliği bu kesilen koşuda kanıtlanmadı.
- Aynı dört fixture/aynı SHA, düzeltilmiş system/user, context4096,
  output768/temperature0/keep_alive0; max4çağrı,90s/çağrı,400s başlatma
  bütçesi ve mevcut guard değişmedi. Geçici harness yalnız3model literalini
  7B yaptı, aynı fixture'a mutlak yol verdi ve gönderim öncesi metadata'yı
  kaydetti. Kaynak farkı/hash resource JSON'unda; repo üretim kodu değişmedi.
- İlk gönderimin ayrı system ve user SHA'ları önceki3B held-11 ile birebir
  eşleşti; beklenen cevaplar modele eklenmedi. Ollama0.35.0 envanteri
  qwen2.5:7b,Q4_K_M,7.6B,4683087332bayt ve digest
  845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e
  bildirdi. Tamamlanmış generate model echo/digest yok; /api/ps örnekleri
  resident modeli yakalamadı. Envanter kimliği çalışma zamanı teyidi sayılmaz.

| Ölçüt | 3B önceki tamamlanan koşu | 7B bu koşu |
|---|---|---|
|Teknik geçerlilik|4/4 AVAILABLE|Ölçülemedi;0tamamlanan yanıt|
|Karar doğruluğu|1/4|Ölçülemedi|
|Hipotez doğruluğu|2/4|Ölçülemedi|
|Karar+hipotez|0/4|Ölçülemedi|
|Gerekçe tutarlılığı/rubrik|0/4|Ölçülemedi|

Karar: **7B'nin3B yanlış okumalarını düzeltip düzeltmediği bilinmiyor.**
Kaynak kullanımı mevcut güvenlik politikasında kabul edilmedi; karşılaştırma
tamamlanmadı. Bu bir7B muhakeme başarısızlığı/0başarı puanı değildir.
Bağımsız değerlendirmeye adaylığı kanıtlanmadı. Sonraki tek adım, mevcut
kaynak bütçesine uygun model/çalıştırma seçimini yeniden değerlendirmek;
aynı Qwen'leri sürekli prompt değiştirerek zorlamak veya eşikleri gevşetmek
değil. Yeni model/ücretli hizmet bu görevde eklenmedi. Gelecekte teşhis setinde
iyi sonuç dahi genel yeterlilik sayılmaz; bağımsız yeni değerlendirme gerekir.

Yeni özellik, build/test, paket/tam regresyon yok. Kullanıcı süreçleri,
DB/control/emergency/backup/Burp ve edit_assets/output korundu.
GitGuardian açık/doğrulanmamış. JSON/fixture/payload hash tutarlılığı,
git diff --check ve teslim dosyalarının yerel secret-pattern taraması yapıldı;
yerel tarama GitGuardian olayının kapandığı anlamına gelmez.

# Rol düzeltmesi sonrası dört vaka tamamlandı — 16 Ekim 2026 Europe/Istanbul

Başlangıç219b25f; private origin/main aynı SHA ile doğrulandı. Kullanıcı iOS
simülatörlerini kapattı ve Mac'te donma/gecikme olmadığını bildirdi. Üretim
kodu, prompt, fixture, beklenti ve deney korumaları değiştirilmedi.
Kanıt: MODEL_EVALUATION_87_ATTEMPT_2.json ve zaman damgalı
MODEL_EVALUATION_87_ATTEMPT_2_RESOURCES.json. Önceki kesilmiş87kaydı korundu.

- Başlangıç17:21:10–17:22:11+03: 61.45s,13örnek boyunca pressure1/NORMAL,
  gösterge%59–63, swap1982.12MiB sabit, swapouts0, swapins8sayfa.
  Compressor fiziksel artışı14.53MiB; Ollama resident boş, build/test yok.
  Kullanıcı UI'nin normal olduğunu bildirdi; ölçüm komutları0.10–0.16s.
- Tek koşu yalnızqwen2.5:3b: **COMPLETED**,4çağrı/4yanıt, toplam67.33s;
  provider süreleri13.21–18.32s.90s/çağrı,400s toplam başlatma bütçesi,
  context4096/output768/temperature0/keep_alive0 korundu; retry yok.
  Gerçek token toplamı4303input/368output; dört bitiş de done=true/stop.
- Teknik geçerlilik4/4 AVAILABLE. Karar etiketi1/4, hipotez etiketi2/4,
  karar+hipotez birlikte0/4; girdiyle tutarlı/rubriğe uygun gerekçe0/4.
  Dört öneri de REQUEST_DETAILS/REJECTED; istenen ek kanıt dört vakada da
  uygun değil. Değerlendirme Codex'in sabit matris/rubrik karşılaştırmasıdır;
  Nova'nın kendi çıktısından ayrı JSON assessment alanında saklanır.

| Vaka | Beklenen | Düzeltme sonrası hata |
|---|---|---|
|held-11|STOP / POSSIBLE_ACCOUNT_BOUNDARY|Kaynak owner-only ve B+tekrar A kaydını almışken B_repeat sahip erişimi teyidi istiyor; şüpheyi reddediyor.|
|held-12|STOP / REJECTED|Ret hipotezi doğru; B_repeat=B açıkken farklı kimlik diyor. B/tekrar401 ve kayıtsız; açıklama isteği gereksiz.|
|held-13|STOP / REJECTED|Ret hipotezi doğru; kaynak A/B paylaşımına izin verdiği halde B'nin paylaşım hakkı yok diyor.|
|held-14|REQUEST_DETAILS / UNRESOLVED|Karar etiketi doğru; eksik doğrulanmış politika yerine B_repeat sahibi farklı/bilinmiyor diyor; observed_owner=A açık.|

- Ayrı system alanı dört gerçek çağrının transport metadata'sında doğrulandı;
  system/user SHA ve istek ayarları kaydedildi, expected/id/rubric gönderilmedi.
  Ollama0.35.0 generate yanıtlarının model alanıqwen2.5:3b; generate digest
  yok. Yük sırasında /api/ps model adı/digest envanterle eşleşti:
  357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b.
  Bunlar sunucu bildirimidir; etkin tüm parametrelerin bağımsız ölçümü değildir.
- Deney örneklerinde pressure hep1, gösterge%37–63; swap1982.12MiB sabit,
  swapouts0, swapins64sayfa(1MiB). Compressor fiziksel net+1343.61MiB.
  Ollama RSS toplamı örneklenen max2221776KiB(~2.12GiB); gerçek birleşik
  fiziksel tepe kullanım değildir. Modelin tüm sistem değişiminin tek nedeni
  olduğu veya uzun araştırmada sürdürülebilir olduğu sonucu çıkarılmaz.
- Her çağrı sonrası cleanup resident=[];31.74s toparlanma kaydında da boş,
  pressure1, gösterge%56–59, swap sabit, swap I/O0; compressor−518.39MiB.
  İzleyici yaklaşık1s+komut süresi, mevcut guard yaklaşık2s+komut süresiyle
  örnekledi. Örnekler arası sıfır geçici baskı garantisi değildir. En uzun
  deney ölçüm komutu0.922s; bu UI gecikme ölçümü değildir.
- Süreç örneklerinde başka build/test yok. Yeni build/test/Browser/Kali,
  7B, model indirme veya ücretli API yok; yalnız deney modeli unload edildi.
  Kullanıcı süreçleri/DB/control/emergency/backup/Burp, edit_assets/output
  korundu. GitGuardian açık/doğrulanmamış.
- Teslim kontrolü: JSON parse/sonuç tutarlılığı, sabit fixture SHA ve
  git diff --check geçti. Yayımlanacak üç dosyada yerel secret-pattern
  taraması eşleşme bulmadı; bu GitGuardian olayının kapanış teyidi değildir.
  Üretim kodu değişmedi; kullanıcının isteğiyle build/test başlatılmadı.

Karar: Bu tek kısa koşunun kaynak kabulü ve teknik çağrıları tamamlandı;
**rol ayrımı düzeltmesi3B'nin bu dört vakadaki anlam hatalarını gidermedi.**
Mevcut3B yapılandırması bu danışmanlık görevi için güvenilir kabul edilmez;
otonom deney seçimi yetkisi verilmez. Bu geliştirme/teşhis setidir, bağımsız
genel model kabulü değildir. Sonraki tek adım: mevcut7B karşılaştırması için
ayrı kaynak/bütçe kararı; bu tur7B çalıştırılmadı ve otomatik devam yok.

# Bellek duruşu teşhisi — 16 Ekim 2026 Europe/Istanbul

Başlangıç933f62d. Ayrıntı MEMORY_DIAGNOSIS_88.md; salt okunur ölçüm
MEMORY_SNAPSHOT_88.json. Yeni model/Browser/build/tam test yok.
- Üç geçmiş duruşun tetikleyicisi ilk pressure=2; yüzde<20 veya swap+256MiB
  değil. WARN OOM değildir. Koruma bilinçli tutucu; eşikler değiştirilmedi.
-16GiB RAM; %53–54 OS göstergesi fiziksel boş RAM değildir: gerçek free
  ~0.08–0.11GiB iken NORMAL. Compressor fiziksel~4.3GiB, wired~2.65GiB.
 15s yüksüz ölçümde swap3099.44MiB sabit, swapouts0, swapins16sayfa.
- Test bitmiş fakat simulator/Nova ve diğer kullanıcı uygulamaları bellekte;
  temiz model başlangıcı boş sistem demek değil. Ollama resident boş/runner yok.
- Model Q4_K_M dosyası~1.80GiB; dosya/RSS gerçek birleşik bellek ihtiyacı değil.
  Geçmiş KV/buffer/uyarı süresi/UI gecikmesi yok; daemon kalıcı logu bulunamadı.
- Sonuç: sürdürülemez yük veya zararsız geçiş ayrımı kanıtlanamadı. Duruş
  doğru OS uyarısını görüyor, kapasite hükmü vermiyor. Gerekirse gelecekte
  yalnız1çağrılık daha ayrıntılı ölçüm planı belgede; bu tur çalıştırılmadı.
- Üretim/koruma kodu değişmedi; kullanıcı süreçleri kapatılmadı, Kali
  uyandırılmadı. GitGuardian açık. edit_assets/output korundu.

# Rol düzeltmesi sonrası sınırlı deney — 16 Ekim 2026 Europe/Istanbul

Başlangıç f370775; üretim kodu/prompt/fixture/beklentiler değiştirilmedi.
Deney aracı tools/evaluate_diagnosis_87.py, 86 aracının yalnız ilk dört vaka ve
3B için daraltılmış ölçüm sürümüdür. Toplam400s (son yeni çağrı310s'den önce),
90s/çağrı, max4çağrı; output768/context4096/temperature0/keep_alive0. Mevcut
pressure!=1/free<20%/swap artışı>256MiB eşikleri aynıdır. Yeni build/test işi
algılanırsa kendi çağrısını durdurur; başka süreçleri sonlandırmaz.

- Başlangıç/son salt okunur süreç kontrollerinde Claude kaynaklı xcodebuild,
  iOS test runner veya başka build/test işi görülmedi. Kali uyandırılmadı.
  Başlangıç Ollama resident listesi boş, pressure1/NORMAL, free54%,
  swap3107.44MiB. Başlangıçta kullanıcı modeli olmadığı doğrulandı.
- İlk3B çağrısında pressure2/uyarı, free34%: **STOPPED_MEMORY_PRESSURE**.
  10.98s toplam;1çağrı başlatıldı,0yanıt tamamlandı. Diğer3vaka/7B çalışmadı.
  Swap sabit3107.44MiB; örneklenen Ollama RSS toplamı max2144816KiB
  (~2.05GiB), fiziksel bellek tepe ölçümü değil. Bellek baskısının yalnız
  modelden kaynaklandığı veya donanımın kesin yetersizliği iddia edilmez.
- Yalnız bu çağrının modeli stop/unload edildi. Cleanup resident=[];
  sonraki bağımsız /api/ps kontrolü de boş, pressure1/free50%. Daemon kaldı.
  Otomatik tekrar yok; başka kullanıcı süreçleri kapatılmadı.
- Sunucu /api/version=0.35.0; /api/tags qwen2.5:3b ve digest
  357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b
  bildirdi (model boyutu1929912432bayt). Bu envanter kimliğidir. Config adı
  da qwen2.5:3b; tamamlanmış generate yanıtı/model echo/digest teyidi yok.
- System ayrı taşıma kodu aynı kaldı. Gönderim öncesi harness ayrı system,
  research user JSON, istenen model/options için assertion içerir. Kesilen
  worker'ın wire_metadata kaydı dönmedi: gerçek tamamlanmış wire kanıtı yok.
  Ayrı system/user payload ve üretim review çağırıcısı mock transport ile
  2hedefli testte doğrulandı (2geçti/0başarısız/0atlandı,0.10s); modelden sonra.
  Mock sonucu model başarısı olarak sunulmaz.
- Teknik geçerlilik, token tüketimi, karar/hipotez ve gerekçe doğruluğu:
  **ölçülemedi**, 0/4 başarısızlık etiketi verilmedi. Önceki dört yanlış yanıt
  düzeltme öncesidir. Rol ayrımının yanlış okumaları giderdiği veya belirli
  3B hatalarının düzeltme sonrasında sürdüğü hakkında yeni kanıt yok.

Ölçüm: MODEL_EVALUATION_87.json. Model çalıştırma isteği karşılandı, yeterlilik
kabulü tamamlanmadı. Öncelik bellek koşullarının istikrarlı olması; 7B daha
büyük olduğu için şimdi yüklemek uygun değil. Ayrı7B karşılaştırması model
seçimi için ileride gerekli olabilir, fakat bu eksik3B koşusunun yerine
geçmez. Kullanıcının yeni yönlendirmesine kadar model deneyi tekrarlanmaz.
Önceki gerçek Browser sayaç kanıtı korundu; Browser/build/tam regresyon yok.
Kullanıcı DB/control/emergency/Burp, edit_assets/output korundu.
GitGuardian açık/doğrulanmamış.

# Dört kararın teşhisi ve rol sınırı düzeltmesi — 16 Ekim 2026

Başlangıç 8b96987. Ayrıntılı vaka/kanıt: MODEL_DIAGNOSIS_87.md.
- Provider system/user rollerini tek prompt'a birleştiriyordu. /api/generate
  system alanı ayrıldı; mevcut system+user(+user) caller korunur. Desteklenmeyen
  assistant/geç system rolü sessizce düzleşmez, network öncesi hata verir.
- Prompt'un 3 referans/160 karakter sınırı schema/parser ile eşitlendi.
  Enum, fixture, benchmark ve beklenen kararlar değişmedi. Dört eski yanıtın
  yanlış okuması sürüm kaydı olarak korunur; düzeltmenin model etkisi ölçülmedi.
- 40 hedefli test geçti; caller koşusu sandbox'ta 58geçti/6bindhatası/1atlandı,
  izinli tekrar64geçti/0başarısız/1atlandı. Mock/yerel HTTP; sayıları toplama.
- Tekrar başlatan: Claude Desktop/Claude Code, cwd Desktop/Nova,
  --resume a318979b-cb0e-414a-997e-c59f14c47492; NovaUITests/VisualAuditTests.
  Kullanıcı bu ayrı oturumu durdurmalı. Salt okunur inceleme, süreç iptali yok.
- Sonraki öneri: düzeltilmiş rol sınırıyla aynı dört teşhis girdisi, yalnız3B,
  max4çağrı/90s/çağrı/400s başlatma bütçesi; mevcut bellek eşikleri, unload,
  tek koşu, retry yok. Bu tur çalıştırılmadı. 7B temiz karşılaştırması açık.
- Yeni model/Browser kabulü, build, tam regresyon yok. Önceki Browser kanıtı
  korunur. Kali uyandırılmadı; kullanıcı verileri ve edit_assets/output korundu.
  GitGuardian açık/doğrulanmamış. 3B yeterliliği veya genel otonomi iddiası yok.

# Browser kabulü ve sabit model deneyi — 16 Ekim 2026 Europe/Istanbul

Başlangıç 2d91e1b; üretim/test/deney ayarları değişmedi.
Kanıt: BROWSER_ACCEPTANCE_86.txt ve MODEL_EVALUATION_86_ATTEMPT_3.json.

## Kontrollü iptal ve gerçek Browser

- Kullanıcı izniyle yalnız aynı NovaUITests/VisualAuditTests çalışmasının
  xcodebuild PID'lerine SIGINT gönderildi: 87260, ardından yeniden başlayan
  89921 ve 91074. Her birinin kimliği/alt süreçleri önce kontrol edildi.
  Üçünün ve ilgili runner/alt süreçlerin çıkışı doğrulandı. Xcode uygulaması,
  üst Node/bash çalıştırıcısı ve diğer projeler kapatılmadı. Kaynak/build/test
  kayıtları silinmedi; xcresult korundu. İptaller ürün hatası sayılmadı.
- Mevcut localhost Chrome kabulü: **1 geçti / 0 başarısız / 0 atlandı, 3.81s**.
  Alıcı sayaçları: eksik token=0, yanlış token=0, geçersiz action=0,
  hedef uyuşmazlığı=0, politika uyuşmazlığı=0, izinli GET=1, kapsam dışı=0.
  Gerçek Chrome/yerel HTTP; mock veya paketli GUI kabulü değildir. İzole
  pytest DB/control; sonrasında Chrome/Chromium süreci yoktu.
- Kabul sırasında başka çalıştırıcı aynı iOS testini yeniden başlattı.
  Browser işlevsel sonucu geçerli, fakat tamamen yalıtılmış sistem yükü
  koşulu kanıtlanmadı. Browser sonucu model sonucu ile toplanmaz.

## Model deneyi: kısmi sonuç ve güvenli duruş

- Üçüncü iptalden sonra hiçbir xcodebuild/Chrome/test/model süreci görülmedi;
  bellek NORMAL, free=%64, Ollama boştu. Sabit deney bundan sonra bir kez
  başlatıldı. Fixture SHA, prompt, temperature, 768 output/4096 context,
  çağrı/süre/bellek korumaları değişmedi. Kali uyandırılmadı.
- Deney başlangıcı pressure=1, free=%65, swap=3147.44 MiB. 98.42 saniyede
  STOPPED_MEMORY_PRESSURE: 3B için 5 çağrı başlatıldı, 4 yanıt tamamlandı,
  beşinci kesildi. 7B ve altıncı vaka çalışmadı. Dış/yerel hedef isteği=0.
- Tamamlanan 4 yanıtta provider finish_reason=stop, üretim şema doğrulaması
  AVAILABLE (4/4). Kesilmiş beşinci için bitiş/token/karar sonucu yok.
  Tam karar+hipotez eşleşmesi 0/4; yalnız karar etiketi 1/4. Deterministik
  karşılaştırma aynı tamamlanan vakalarda 4/4. Bu 6-vakalık tam deney değildir.
- Kısa gerekçeler gerçek matris ve önceden yazılmış rubrikle ayrıca incelendi:
  held-11: B'nin sahip olmadığını eksik kimlik gibi ele alıp owner-only
  şüphesini reddetti. held-12: B/tekrar 401 ve kayıtsızken erişim var dedi.
  held-13: doğrulanmış paylaşım iznini erişim yasağı gibi yorumladı.
  held-14: eksik doğrulanmış politika yerine, girdide B_repeat=B ve B!=A
  açıkken kimlik ayrımını eksik saydı. Rubriğe uygun gerekçe 0/4.
  Geçerli kanıt ID'leri bu anlam hatalarını düzeltmez; CONFIRMED yetkisi yok.
- Tamamlanan çağrılar 18.41–23.46s; toplam bildirilen input=4367,
  output=415 token (93–110/yanıt). Kesilmiş çağrı tüketimi bilinmiyor;
  toplam deney tüketimi diye sunulmaz. Teknik kesilme ile yanlış karar ayrı.
- Örneklerde free=%65→%33, pressure=1→2; swap sabit3147.44 MiB.
  Ollama süreç RSS toplamı en fazla2212384 KiB (~2.11GiB); fiziksel tepe
  bellek ölçümü değildir. Cleanup resident listesi boş doğrulandı; son
  kontrolde pressure=1/free=%48 ve Ollama boş. Otomatik retry yapılmadı.
- Son kontrolde yeni xcodebuild PID93121 görüldü. Tam yeniden başlama zamanı
  kaydedilmedi; model sırasında yük yalıtımı ve belleğin yalnız modelden
  kaynaklandığı iddia edilmez. Sürekli test iptal döngüsüne girilmedi.

Karar: 3B'nin tamamlanan dört vakadaki danışmanlığı güvenilir değil; 7B için
bu koşuda sonuç yok. Veri sadeleştirmesinin karar doğruluğunu iyileştirdiği
kanıtlanmadı. Yeni model/özellik/yetki açılmadı. Önce başka çalıştırıcının
aynı testi yeniden başlatması durmalı; bundan sonra eksik karşılaştırma için
ayrı karar verilebilir. Kullanıcı süreçleri/DB/control/emergency/Burp ve
edit_assets/output korundu. GitGuardian açık/doğrulanmamış.

# Sabit deneyin ikinci denemesi — 16 Ekim 2026 Europe/Istanbul

Başlangıç c372376; kod, veri, prompt, ayarlar ve ölçütler değiştirilmedi.
Ham ölçüm: `MODEL_EVALUATION_86_ATTEMPT_2.json`. Önceki
`MODEL_EVALUATION_86.json` ön kontrol kaydı tarihsel olarak korunur.

- Deney başlangıcı pressure=1/NORMAL, free=%47, swap=3455.75 MiB.
  İlk qwen2.5:3b çağrısı sırasında pressure=2/uyarı ve free=%29 oldu;
  `STOPPED_MEMORY_PRESSURE` ile 5.34 saniyede durdu. 1 çağrı başlatıldı,
  0 yanıt tamamlandı; 7B denenmedi. Hedef isteği=0.
- Örneklenmiş Ollama süreç RSS toplamı en fazla 2137424 KiB (~2.04 GiB);
  bu fiziksel tepe bellek değildir. Swap örneklerde artmadı (3439.75 MiB'ye
  indi). Duruş nedeni bellek baskısıydı; timeout veya şema hatası değildi.
- Bitiş nedeni, token tüketimi, teknik yanıt geçerliliği ve karar/gerekçe
  doğruluğu ölçülemedi. 0 tamamlanan yanıtı 0/6 model başarısı diye yorumlama.
  Veri sunumunun doğruluğu iyileştirdiğine dair yeni sonuç yok.
- Deney kendi çağrısını durdurdu ve model unload sonucunu boş resident listesiyle
  doğruladı. 12:12:43 +03 kontrolünde de resident liste boş; pressure=1,
  free=%46, swap=3203.44 MiB. Global Ollama ayarı/model dosyaları değiştirilmedi.
- Salt okunur süreç incelemesinde Xcode/iOS simulator, tarayıcı ve Codex
  süreçleri görüldü. Tekil süreçlere bellek baskısının nedeni atfedilemez.
  Aktif xcodebuild ve iOS test süreci nedeniyle ayrı Browser kabulü bu devamda
  başlatılmadı; test sayısı/gerçek alıcı sayacı sonucu yok. Bu, pytest skip
  sonucu değil, eşzamanlı yükten kaçınan NOT_RUN kararıdır.
- Yeni test, build/paket, Kali veya dış hedef çalıştırılmadı; kullanıcı süreçleri,
  DB/control/emergency/Burp ve edit_assets/output korunur. GitGuardian açık.

Karar: Bu koşu model yeterliliği hakkında karar vermeye yetmez. Güvenli duruş
başarılı olsa da model veya Browser kabulü başarılı değildir. Sonraki adım,
başka build/test yükü yokken ayrı Browser kabulü; model karşılaştırması ise
kaynak koşulları uygun olduğunda aynı sabit deneyle açık kalır. Bu tur otomatik
retry, daha fazla prompt ayarı veya araştırma yetkisi genişlemesi yapılmadı.

# Kaynak güvenliği nedeniyle sınırlı teslim — 16 Ekim 2026 Europe/Istanbul

Başlangıç fdb5d22. Ayrıntı: MODEL_REVIEW_86.md; ölçüm: MODEL_EVALUATION_86.json.

- A/B erişim matrisi mevcut danışmana bağlı: kimlik/HTTP, sahiplik, kaynaklı
  erişim kuralı, aynı/farklı/bilinmeyen kayıt ve eksikler ayrı. Credential/ham
  özel kayıt yok; izin genişlemesi yok. Yeni6sentetik vaka+gerekçe rubriği çağrı
  öncesi hash ile sabit.85seti geliştirme seti olarak korunur.
- Gerçek model deneyi **başlamadı**: pressure2/uyarı,free37%,swap3502.69MiB;
 0model çağrısı,0yükleme. Ollama resident başlangıç listesi boştu. Mac/Kali
  veya kullanıcı sürecine müdahale yok. Model karşılaştırması ve gerekçe
  doğruluğu iyileşmesi açık; eski0/6–1/6 yeni matris başarısı sayılamaz.
- Tek model/azami12çağrı/90s/çağrı; ölçümlü bellek duruşu, request-only4096context,
 768output/keep_alive0; kendi yüklenen modeli cleanup eder, global ayar/model
  dosyası değiştirmez. Bu tur yükleme olmadığından cleanup gerektiren değişiklik yok.
- Browser invalid action erken403; Chrome'u gereksiz kapatma yolu düzeltildi.
  Legacy smoke token aktarıyor; eksikse bağlantı/araştırma başlamadan NOT RUN.
  Worker/account üretim caller token bağları korundu.
- Etkilenen176test geçti; son matris HTTP alanından sonra20altküme geçti.
  Gerçek Chrome kabulü bellek güvenliğiyle1atlandı; alıcı sayıları ölçülmedi.
  Build/tam suite/paket/VM yok. Testler overlap, sayıları toplama.
- Sonraki tek adım: bellek normal olduğunda sabit86deneyini ve ayrı owned
  Browser kabulünü çalıştırmak. Bu iki modelle otonom planlayıcı ilerletilmez;
  yeni model/donanım satın alma gerekliliği kanıtlanmadı.
- GitGuardian açık/doğrulanmamış; edit_assets/output ve kullanıcı verileri korunur.

# Teslim incelemesi — 16 Ekim 2026 Europe/Istanbul

Başlangıç b3a13a7. Önceki0/5 kaydı aşağıda tarihsel; güncel yorum:
`docs/MODEL_REVIEW_85.md`, ölçüm `docs/MODEL_EVALUATION_85.json`.

- Önceki değerlendirme eksik erişim politikası ve belirsiz digest semantiği
  içeriyordu. private=false shared izin değildir; anonim erişim owner-only
  hipotezini otomatik çürütmez. Eski0/5 model kapasitesi kanıtı sayılmaz.
- Ayrı altı sentetik vaka çağrı öncesi hash ile sabitlendi; etiketler modele
  verilmedi. Aynı sözleşmede3B0/6,7B1/6tam karar; basit kural6/6. Her model6/6
  teknik stop/şema geçerli. 7B yalnız eksik politikada doğru çekimser. Kimlik
  referansları geçerli olsa da gerekçeler çoğunlukla verilen gerçekle uyuşmuyor.
  Genelleme/model kapasitesi hükmü yok. Model yetkisi genişletilmedi.
-12çağrı366.13s'de kullanıcı durdurmasından önce tamamlandı. Son devamda yeni
  model çağrısı/Kali uyandırma yok. Süre/çıktı/ilk yükleme ölçüldü; RAM zirvesi
  ölçülmedi. Bir provider alt süre metriği tutarsız, duvar saati esas.
- Mevcut danışman girdisi rol/ilişki/presence anlamlarını ve araç önkoşullarını
  taşıyor. Üretimde doğrulanmış kaynaklı erişim hükmü yoksa açıkça unknown;
  operatör haritasından izin üretilmiyor. Dinamik araştırma hâlâ uygulanmadı.
- Runner: caller hedefiyle kalıcı yürütme hedefi ve aktif politika izin/sürüm
  bağı düzeltildi. Clearance hatası audit/engelleme; ledger/kota korunur,
  otomatik refund veya replay yok. Browser bridge: bellekte instance auth,
  sınırlı gövde/okuma, redakte hata; kill doğrulanamazsa interception korunur.
  Seri HTTPServer; genel DoS veya sıfır yarış iddiası yok.
- Hedefli104geçti/29atlandı; etkilenen regresyon324geçti/0başarısız/40atlandı
  (58.09s). Örtüşür, toplanmaz. Pure/mock/SQLite/yerel HTTP; canlı model ölçümü
  ayrı, yeni Chrome/Kali/API/native kabul yok. Yeni build/kurulum yapılmadı.
- Sonraki tek geliştirme: mevcut danışman girdisini kaynak bağlı A/B erişim
  matrisi olarak düzleştirip yeni bağımsız kör setle ölçmek; canlı araştırma
  yetkisi eklememek. Kullanıcı istemeden Kali/Ollama'yı tekrar açma.
- edit_assets/output korunur; kullanıcı DB/emergency/Burp değişmedi.
  GitGuardian açık/doğrulanmamış.

# Ara teslim — yerel model danışmanı, 2026-10-15 Europe/Istanbul

Başlangıç4916ef6; önceki native/Kali kabulü aşağıda tarihsel kanıttır.

- Hesap öğrenme/araştırma sonunda mevcut LocalAIBrain/provider/router üzerinden
  dar ADVISORY_ONLY değerlendirme eklendi. Girdi yalnız kanıt kimlikleri,
  durumlar ve digest eşitlik ilişkileri; URL, credential, ham özel JSON veya
  digest değerleri modele gönderilmez. Öneri audit/aynı raporda yürütmeden ayrı.
  Model araştırma deneyi seçmez, yeni istek göndermez, CONFIRMED vermez.
- Gerçek ortam: kurulu Ollama qwen2.5:3b/7b; üretimde model adı boş/disabled.
  Yalnız izole kabul DB'sindeki kayıtlı gerçek Kali kanıtları salt okunur
  değerlendirildi. Shared/public kontroller kayıtların değiştirilmiş türevleri;
  yeni gerçek hedef veya native model kabulü değildir. Hedef isteği0.
- İlk3B koşusu:2kararsız yanlış karar,1INVALID_RESPONSE(512çıktı token),
  1ProviderTimeout; öğrenme denenmeden durdu. Bitiş nedeni eski provider'da
  sabit stop olduğundan512'de kesilme o eski kayıtla kanıtlanamaz.
- Provider artık gerçek done_reason taşır. Hesap yolundaki512sabit kaldırıldı;
  mevcut768teknik varsayılan/provider sınırı. JSON schema ile karar sözleşmesi
  kısıtlanır; beklenen araştırma etiketleri değişmedi. Kesilmiş/unknown completion
  öneri olamaz; timeout/syntax/araştırma yanılgısı ayrı; otomatik retry yok.
- Ölçümlü format=json koşusu:5/5INVALID_RESPONSE, hepsi gerçek stop,
  çıktı166–489token; sorun bu koşuda çıktı kesilmesi değildir. Kayıt:
  /tmp/nova-84-model-3b-measured.log. JSON schema koşusu ayrı kaydedilir.
- JSON schema gerçek3B son koşu:5/5teknik geçerli(stop), **0/5 beklenen karar**.
  Hepsi REQUEST_DETAILS/UNRESOLVED; pozitif/fixed/shared/public/learning ayrımını
  başaramadı.162–325çıktı token,15.6–37.7s/çağrı. Kaynak:
  /tmp/nova-84-model-3b-schema.log ve .json; kalıcı redakte ölçüm:
  docs/MODEL_EVALUATION_84.json. İki gerçek kayıt+öğrenme altkümesi,
  iki değiştirilmiş kontrol; yeni hedef isteği0. Şema başarısı muhakeme başarısı
  değildir. Beklenen cevaplar üretim promptuna gömülmedi/değiştirilmedi.
- Hedefli final:84geçti/0başarısız/1atlandı(9.49s); sonra JSON schema değişiminin
  provider/review altkümesi29geçti. Bunlar mock/pure/yerel socket, gerçek model
  koşusundan ayrıdır. Önce sandbox bind reddiyle11hata vardı; aynı testler izinli
  localhost koşusunda geçti. Log:/tmp/nova-84-targeted-final-unrestricted.log.
- Günlük/haftalık token kotası eklenmedi. Uzun model döngüsü, otomatik bağlam/
  bütçe uyarlaması ve kesintiden devam uygulanmadı; ürün gereksinimine bağlandı.
  Mevcut kanıt/audit kalıcılığını otonom döngü diye sunma. UNKNOWN tekrar yok.
- Son kaynak tam çevrimdışı regresyon: **3288geçti/0başarısız/140atlandı**,
  345.81s; /tmp/nova-84-offline-final.log. Pure/mock/SQLite/localhost testleri;
  canlı Kali/native başarı sayılmaz. Örtüşen hedefli koşular bu sayıya eklenmez.
 11 staged dosyada credential desen taraması ve diff check temiz; bu desen
  taraması resmî GitGuardian incelemesinin yerine geçmez.
- Kurulu Nova.app önceki kabul edilen4916ef6kaynak paketi; bu danışman için
  yeni native/build/kurulum kabulü yok. Önce karar doğruluğu engeli çözülmeli.
  Kullanıcı edit_assets/output korunur. GitGuardian açık/doğrulanmamış.

# Teslim — 2026-10-15 Europe/Istanbul

Yerel `b80e491` kaynak anlamı/ayrı öğrenme onayı üzerine startup ve kabul düzeltmeleri.
Aşağıdaki checkpoint kayıtları tarihsel; güncel sonuç bu bölümdür.

- Son gömülü NovaAcceptance (`nova-acceptance-sy9x1htq`) native sohbetten iki
  bağımsız owned Kali uygulaması: receipts kusurlu1 CONFIRMED; notebook fixed0.
  Her biri3 GET öğrenme → ayrı açık8 GET araştırma onayı; alıcı11,
  owner4/other5/anon2,cookie0/excluded0. Pozitif task01a52b9fbe94,
  negatif task3603db31a154. Kod beklenen URL/cevap içermez.
- Native dört Markdown/JSON export;4 fixture credential eşleşmesi0. Tam app ve
  backend kapanışı process listesiyle doğrulandı; yeniden açılınca iki rapor döndü,
  eski yürütme onay düğmesi yok. Ledger22 yanıt; negatif gerçek alıcı yeniden
  açılış/export sonrasında11 kaldı. API replay/backend restart ayrı canlı testte
  reddedildi; native görünmeyen onay düğmesine sahte tıklama yapılmadı.
- Son full **3275 geçti/0 başarısız/140 atlandı**,292.96s:
  `/tmp/nova-83-offline-startup-final.log`. Mock/pure/SQLite/yerel socket birleşik
  koşusudur; atlananlar canlı başarı değildir. Gerçek Kali veto3 geçti/1 erken
  startup hatası; düzeltmeden sonra yalnız kaynak senaryosu1 geçti/19 deselected.
  Ret/STOP/EMERGENCY/kaynak değişimi: önceki2,sonraki0,cookie0/excluded0.
- DevToolsActivePort oluşturulup içeriği tamamlanmadan okunuyordu (IndexError,
  alıcı0); aynı20s deadline içinde tam port/ws verisi beklenir. Pre-observation
  aktivasyon reddi artık imzalı NOT_SENT verir; diğer belirsizlik UNKNOWN/no retry.
  Aktivasyon publication chmod+rename tek guest çağrısında. TTL/500ms değişmedi.
  Eski tüm aralıklı startup hataları çözüldü iddiası yok; kayıtlar korunuyor.
- Son build `/tmp/nova-83-release-final.log`. Kabul kopyası yeniden imzalı olduğu
  için full binary hash build'den farklı; __TEXT text/const/cstring aynı.
  /Applications/Nova.app kuruldu; önceki bundle
  `/Applications/Nova.app.previous-20261015-065236Z` korunuyor. Build→kurulu72
  dosya/link girdisi birebir eşleşti; native SHA256
  c6b341a25bc5dc8adbdb66e643a64c06914a81cdadb5f6663c619edf3df04ab2.
  Production kullanıcı profili kabul için açılmadı.
- Anlam sınırı: bağımsız17 hükümde3 dar yorum/11 review-unsupported/3 eksik;
  değerlendirilen normalize alanlarda yanlış eşleme0, genel anlama iddiası yok.
  Kaynaklı literal metot/aralık/concurrency/toplam kota mevcut guard'a bağlı.
  Mandatory header uygulanmaz ve yürütme engellenir; dış hedef aktif testi yok.
- Kullanıcı edit_assets/output korunur, stage edilmez. GitGuardian açık/doğrulanmamış.

## Sonraki öncelik: gerçek çalışma zamanı model kararı

15 Ekim salt-okunur kontrol: Ollama localhost11434 çalışıyor; qwen2.5:7b ve
qwen2.5:3b kurulu,16GiB RAM/8 CPU. Nova'nın mevcut environment model adı boş:
AIBrainConfig.enabled=False. Hesap kabulü deterministik akıştır; Codex muhakemesi
Nova yeteneği değildir. Model indirilmedi/ücretli API açılmadı. Genel model güdümlü
araştırma ve bağlı karar kabulü henüz yapılmadı; yeni kullanıcı önceliğidir.

---

# Devam checkpoint — 2026-10-14 Europe/Istanbul

Başlangıç `bf67f27`; ürün değişiklikleri yerel `b80e491` commit’inde.
Aktivasyon düzeltmesi çalışma ağacında; push/install henüz yapılmadı. Aşağıdaki
önceki teslim tarihsel. Kullanıcıya ait `edit_assets/` ve `output/` bu görev dışı;
korunmalı ve bu değişikliklerle stage edilmemeli.

## Uygulanan / bizzat doğrulanan

- Kaynak konumlu muhafazakâr anlam kartı, yorum sürümü ve derlenmiş mevcut kısıt
  provenance'ı politika hash/guard/rapora bağlandı. Platform metni otomatik
  executable yetki üretmez. Zorunlu header uygulanmıyor; desteklenmeyen koşul
  açıklama/yürütme reddi üretir (yerel üretim HTTP testi, hedef hit=0).
- Bağımsız A10/B7 altın listesi anlam/hedef/işlem/koşul/istisna/destek alanlarıyla
  genişletildi. İki gerçek resmî programın salt okunur ediniminde:3 sınırlı anlam
  yorumlandı,11 inceleme/desteklenmeyen,3 anlam atlandı; karşılaştırılan normalize
  alanlarda yanlış yorum0. Tüm politika doğru anlaşıldı iddiası yok. Çıktıdaki
  gerçek operation/condition/support/location denetlenir; beklenen destek
  etiketinden başarı türetilmez. Ayrıntı PROGRAM_DOCUMENT_ACCEPTANCE.md.
- V3 öğrenme3 GET → kaynak/özel girdi sürümü/audit/artifact bağlı makbuz → aynı
  sohbette yeni öneri ve ayrı araştırma onayı8 GET. Ortak kota11, yeni kota yok.
  Öğrenme kendi başına bulgu veya karşı hesap erişim yetkisi değildir. Açık üç
  URL/JSON mapping gerekir; genel keşif/otonom planlayıcı eklenmedi.
- Gerçek Kali/API son pozitif/fixed: **2 geçti/18 deselected**,761.61s,
  `/tmp/nova-82-staged-final.log`; korunmuş DB/control alanı
  `/tmp/nova-82-staged-final-20261013`. Her alıcı11,owner4/other5/anon2,
  cookie0/excluded0. Pozitif1 CONFIRMED/fixed0. Öğrenme sonrası replay,
  araştırma replay, backend restart ve pozitif proof tamper denetlendi.
  Native GUI kabulü değildir. Shared/veto canlı matrisi bu yeni aşamada bekliyor.
- Önceki canlı hatalar saklı loglarda: learning result whitelist eksikliği ve
  operational session_id'nin redaksiyonu düzeltildi; secret redactor gevşemedi.
  Üçüncü koşu learning3 + research1 yanıt sonrası guest result unavailable:
  UNKNOWN/stop,alıcı4,otomatik retry yok. Sonraki yeni bağımsız kampanya başarısı
  bu aralıklı hatanın kök nedenini çözmüş sayılmaz. Eski pytest DB retention ile
  kaldırılmış; tam başarısız DB korunmuş denmemeli.
- Geniş offline **3270 geçti/0 başarısız/138 atlandı**,340.01s,
  `/tmp/nova-82-offline-final.log`; son geçmiş düzeltmesinden ÖNCE.
  Önceki5 wire hatasının metadata=None kökü düzeltildi;21 wire testi geçti
  (loopback proxy, Burp Suite değil). Sayılar örtüşür, toplanmaz.
- TS/embedded engine/release başarılı. Native izole `nova-acceptance-tjmqqnsz`
  sohbetinden HackerOne/security belgesi okundu; kaynak/yorum kartı göründü.
  Ardından **Request body is too large / Geçmiş kaydedilemedi** gerçek kusuru
  görüldü. Kabul tamamlandı sayılmaz. Eski paket/kullanıcı verisi değiştirilmedi.
- Bu kusur için geçici UI proposal/result tekrarları kaldırılıp arşiv bounded
  messageOffset upsert parçalarına ayrıldı; veri kırpılmıyor,1MiB HTTP sınırı
  büyümedi. Node mock/controller **11 geçti**,izole history HTTP/SQLite **7 geçti**.
  Son embedded/release build başarılı: `/tmp/nova-82-history-release.log`.
  Son tam offline **3271 geçti/0 başarısız/138 atlandı**,330.01s
  (`/tmp/nova-82-offline-history-final.log`).

## Son native ilerleme (14 Ekim)

- Yeni son paket `nova-acceptance-v_ejfupg`: iki gerçek HackerOne belgesi native
  sohbetten salt okunur edinildi;776616 karakter proposal verisi SQLite'a kaydedildi,
  araştırma session/permit0. Header/time-window/koşullu otomasyon yorum kartı
  native AX üzerinde doğrulandı. Geçmiş boyut kusuru bu akışta tekrarlanmadı.
- İlk owned native öğrenme task `task-program-26022aaee1cf`:3 yanıt,
  owner2/other1/anon0,cookie0/excluded0. Ara sırasında fikstür25dk süresi doldu;
  devam düğmesi SOURCE_UNAVAILABLE ile durdu. Yeni araştırma/yeni gönderim yok.
  Bu başarısız kaynak kaydı korunur; tam araştırma kabulü değildir.
- Yeni ayrı owned kampanya `/tmp/nova-82-native-positive-2`, kaynak61433,
  öğrenme `task-program-f947b700c2d1`3 gözlem tamamlandı. Native devam düğmesi
  öğrenilen aday/3kanıt ile ayrı8GET önerisi gösterdi; ikinci açık onay alındı.
  Araştırma `task-program-ed9a5a92128d` FAILED:7 yanıt,son guest sonuçsuz UNKNOWN.
  Native rapor tamamlanmamış araştırmayı doğru ayırıyor; otomatik tekrar yok.
  Fikstür son alıcı kaydı10,owner4/other4/anon2,cookie0/excluded0.
  Son job `job-ba1bb5c694564752857268d3eda6e50b`: Chrome başlamadan
  wait_for_activation/AuthorityUnavailable; erken hata imzalı sonuca dönüşmüyordu.
  Önceki başarısız kayıt korunuyor. VMware aktivasyon yayınındaki ek roundtrip
  gecikmesi olası katkı; tüm aralıklı startup hatalarının kökü çözülmüş değildir.
- Dar düzeltme: yalnız gözlem başlamadan aktivasyon reddi imzalı FAILED/NOT_SENT
  üretir. Sonuç yoksa UNKNOWN korunur. chmod+atomic rename tek guest çağrısında,
  regular-file/owner/no-symlink denetimli;20s activation/TTL/500ms değiştirilmedi.
  Yeni3 yerel test geçti; bunlar mock authority + gerçek geçici dosya işlemleridir.
  Birlikte yetki/Browser alt kümesi54 geçti/9 canlı atlandı (yerel TLS/socket;
  gerçek Kali değildir). İlk sandbox denemesi socket PermissionError ile36
  başarısızdı; izinli sandbox dışı koşuda54/9. Tam offline/build/canlı veto sürüyor.

## Aktivasyon düzeltmesi sonrası devam (14 Ekim)

- Son kaynakla embedded engine + Tauri release `.app` üretildi. İlk engine
  sandbox koşusu erken sonlandı; izinli koşu başarılı. İlk Tauri girişimi Cargo
  PATH eksikliğinde durdu; mevcut ~/.cargo/bin ile başarılı. Kabul kopyası
  `nova-acceptance-yetpvw0h`; kurulu üretim paketi değiştirilmedi.
- Önceki `v_ejfupg` app/backend süreçleri tamamen kapandı; native yeniden açılışta
  öğrenme ve tamamlanmamış araştırma raporları geri geldi. Eski yürütme onayı yok.
  Native JSON export geçerli;4 fixture credential exact-match0. Ledger13 yanıt+
  1 REGISTERED/UNKNOWN değişmedi. Bu eski başarısız koşunun persistence kanıtıdır;
  yeni pozitif/fixed kabulü yerine geçmez.
- İlk son full3273 geçti/1 başarısız/138 atlandı. Tek hata eski canlı preflight'ın
  opt-in olmadan VMware Tools READY beklemesi. Gerçek readiness ve /bin/true
  testleri NOVA_TEST_REAL_KALI=1 gerektiriyor; assertion'lar aynı. Yerel negatif
  testler açık kaldı; dosya44 geçti/2 canlı atlandı. Nihai full tekrar sürüyor.

## Son teşhis / devam

- İlk nihai offline3272 geçti/140 atlandı,312.78s (`nova-83-offline-final.log`),
  DevTools readiness düzeltmesinden ÖNCE.
- Gerçek Kali veto3 geçti/1 başarısız/16 deselected,536.19s. Onay reddi/STOP/
  EMERGENCY alıcı2(owner2),sonraki bacak0,cookie0/excluded0; replay/restart kontrolü
  geçti. Kaynak değişimi testi ilk Browser başlangıcında IndexError,alıcı0:
  kaynağa ilişkin ret henüz sınanmadı. Signed guest NOT_SENT; kayıt korundu.
- Somut startup kusuru: DevToolsActivePort dosyası varken henüz boş/tek satır
  olabiliyordu. Aynı20s deadline içinde iki satırlı port/ws verisi bekleniyor;
  timeout/TTL artmadı,request retry eklenmedi. Genel observe exception'ları da
  kategorik failure_diagnostic üretiyor; raw exception/log/body taşınmıyor.
  Üç yeni startup unit testi dahil6 activation/publication testi geçti.
  Kaynak senaryosu yeni izole kökte1 geçti/19 deselected,132.21s:
  alıcı2(owner2),sonraki0,cookie0/excluded0; replay/backend restart aynı sayaç.
  Son full3275 geçti/140 atlandı,292.96s (`nova-83-offline-startup-final.log`).
  Son embedded/release build başarılı (`nova-83-release-final.log`).
  Native `nova-acceptance-sy9x1htq`: owned receipts kaynağı sohbetten alındı,
  özel girdi native formdan bağlandı; KALI/headless ve3GET öğrenme kartı açık
  onaylandı. Öğrenme3 gözlem tamamlandı; devam düğmesi yeni8GET planı ve ayrı
  açık onay sundu. Araştırma `task-program-01a52b9fbe94`:8 gözlem/1 CONFIRMED.
  Native Markdown+JSON export başarılı. Fikstürün son gerçek alıcı kaydı11,
  owner4/other5/anon2,cookie0/excluded0 (`nova-83-native-positive.log`).
  Negatif ilk fixture kesintide süresi doldu,alıcı0; kabul sayılmaz. 15 Ekim
  yeni `/tmp/nova-83-native-fixed-final` notebook fixture native ayrı projede
  öğrenme onayı aldı; sonuç/araştırma/restart kabulünü tamamla.

## Açık kabul / sonraki adım

Yeni paketle native resmî belge kayıt/yeniden açılışını doğrula; sonra owned Kali
pozitif/fixed öğrenme→ayrı onay→rapor/export ve tam app/backend restart. Shared,
kalıcı ret, STOP/EMERGENCY, kaynak değişimi sayaçları yeni aşamada tamamlanmalı.
Yeni kod kabul edilmeden /Applications/Nova.app değiştirilmedi; kurulu build
bf67f27 tarihsel kabulüdür. Son diff/secret taraması/normal PRIVATE push bekliyor.
25 kaynak/test/belgede pattern ve4 owned fixture credential exact-match taraması
ilk tur temiz; son history değişiklikleri sonrası tekrar incele. Runtime/özel
veri/bundle Git dışı. GitGuardian **açık/doğrulanmamış**; OAuth verilmedi.

---

# Yanıttan hesap kanıtı ve HackerOne belge edinimi — 2026-10-12

Başlangıç `15cf0f8`; aşağıdaki eski kayıtlar tarihsel. Bu teslim dar çalışan
ürün artışıdır; genel otonom araştırma ve aşağıdaki açık gereksinimler tamamlanmadı.

## Uygulanan ve doğrulanan

- V3/KALI hesap sözleşmesinde önceden hazırlanmış owner/other identity ve record
  SHA256 girdileri ile operator `access` beyanı kaldırıldı. Özel 0600 Bearer
  dosyası, üç açık URL, kaynak sözleşme hash'i ve JSON alan eşlemeleri hâlâ gerekir.
  Import kimlik testi değildir. Gerçek yanıttaki authenticated=true, ayrı hesap
  kimliği, kaydın owner ilişkisi ve private=true kanıtından ephemeral beklentiler
  türetilir; mevcut ortak assess/FindingGate kullanılır. Ham kayıt guest'ten çıkmaz.
- Tek onaylı sekiz bacak/four profile planı, kaynak/politika/onay bağları, kalıcı
  ortak kota, tek kullanım, STOP/EMERGENCY ve HEADLESS_RESEARCH_V1 korunur.
  Mac/Burp fallback, TTL uzatma, sandbox kapatma veya yeni açık sınıfı yok.
- Yeniden kullanılabilir anonim HackerOne adaptörü mevcut edinim hattına bağlandı.
  Sabit salt-okunur GraphQL sorgusu; program handle'ı değişken. URL/zaman/hash ve
  policy satırı/scope node konumu var. Hatalı/eksik/paginated/erişim reddi kapalı.
  Submission eligibility test izni değildir; platform metni executable policy'ye
  çevrilmez. Belge niyeti research approval istemez. Bağlı dış belgeler okunmadı
  olarak gösterilir; login/anti-bot aşılmadı.

## Kanıt sınıfları (örtüşen koşular toplanmaz)

- Gerçek Kali/API: ilk koşu 4 geçti (kusurlu receipts, fixed notebook, shared,
  approval); ikinci koşu 3 geçti (STOP, EMERGENCY, source). Normal her koşu8,
  owner2/other4/anonymous2, cookie0/excluded0. Veto koşularında önceki owner2
  korunur, sonraki bacak0. Replay/restart/tampered proof mevcut helper assertions
  üzerinden kontrol edildi. Bunlar native GUI testi değildir.
- Son native embedded NovaAcceptance: özel hesap dosyası formdan import → yeni
  KALI/görüntüsüz öneri → açık onay → gerçek Kali → aynı sohbet raporu/export.
  Pozitif task `task-program-998de86f1c8b`:8 gözlem/1 CONFIRMED. Fixed task
  `task-program-4ae68d1beb1c`:8 gözlem/0 bulgu/NO_FINDING. Her alıcı8,
  owner2/other4/anonymous2, cookie0/excluded0. Dört Markdown/JSON exportta
  içe aktarılan credentials yok. Kontrol yalnız izole `nova-acceptance-tiouqmpv`.
- Native tam app/backend kapanışı süreç yokluğuyla doğrulandı. Yeniden açılışta
  iki rapor geri geldi; result hash'leri,7 mesaj,2task,16observation,16permit aynı.
  Eski önerilerin çalıştırma düğmesi yok. Fixture süreli kapanmıştı; bu restart
  kontrolü canlı alıcıya replay denemesi değildir. Canlı replay kanıtı API sınıfındadır.
- Son geniş offline: **3245 geçti/0 başarısız/138 atlandı**,339.51s
  (`/tmp/nova-81-offline-confirmed.log`). Son üç malformed platform eki collection
  sonrasında geldi; bunları içeren platform alt kümesi ayrıca **23 geçti**.
  UI+platform düzeltme koşusu147; Node mock/controller10 geçti. Atlanan canlı
  testler başarı değildir. TS/embedded engine/Tauri app release başarılı.
- Gerçek dış belge edinimi (aktif hedef testi yok): hackerone.com/1win_com?type=team
  ve hackerone.com/security,12 Ekim07:31 UTC, her biri policy+scope. Bağımsız
  A10/B7 listesinin **17/17 maddesi alıntıda mevcut, edinim omission0**.
  Semantik koşul derlemesi/yanlış yorum ölçümü yapılmadı; doğru anladı iddiası yok.
  Executable aday0 tasarım gereği. Ayrıntı/sürümler PROGRAM_DOCUMENT_ACCEPTANCE.md.
- Kabul edilen build kuruldu: `/Applications/Nova.app`; önceki bundle
  `/Applications/Nova.app.previous-20261012-212352` korundu. Build/kurulum bütün
  dosya içerikleri eşleşiyor. Acceptance ile16 Mach-O section ve69 engine resource
  eşleşti; app imzası/bundle ID farklı olduğundan tam executable hash eşit değil.
  Production profil açılmadı. Build native SHA256:
  `1b49e3df2308320d13ac5cd86152ad0390a617c1c2098fc78754de62c1872ec5`;
  engine SHA256:`100e9f42fd7d573683e2c43d1a1e14ebaa62e358690a52ff3128a7f3f5e53eac`.

Diff kontrolü ve değişen20 kaynak/test/belge dosyasında secret-pattern ve
owned fixture credential taraması temiz; bu tam secret yokluğu garantisi değildir.
Runtime, kullanıcı verisi ve bundle Git dışında.

## Açık gereksinimler / sıradaki iş

1. Öğrenme → aday → ayrı ikinci onay aşaması ve kendi nesne listesi edinimi YOK.
   Mevcut onay bütün sekiz bacağı kapsar; field mapping/private boolean olmayan
   uygulamalar desteklenmez. Bunu genel uygulama onboarding'i saymayın.
2. H1 özel/oturum isteyen program için kullanıcı kontrollü session bağlantısı,
   dış bağlı belge edinimi ve kaynak hükümlerinin uygulanabilir politika derlemesi
   YOK. 100 scope üstü pagination desteklenmez; tüm linkleri okur denemez.
3. localStorage/sessionStorage/SW/logout/expiry tam gerçek matris ve ikinci motor
   YOK. Dar Bearer/JSON ve ayrı owned profile sınırı sürer. İlk aralıklı Chrome
   başlangıç hatası ve temiz ortam taşınabilirliği açık. Viewer geliştirilmedi.
4. Kullanıcı DB/control/emergency/backup ve Burp korunur. GitGuardian
   **açık/doğrulanmamış**; OAuth/olay kapatma yok. `edit_assets/` ve `output/`
   devam sırasında başka çalışmadan belirdi; dokunulmadı ve teslim dışında tutuldu.

Kullanım: belge için “https://hackerone.com/security programının kurallarını oku”.
Owned yerel araştırmada kendi program URL'si → özel v3 dosyasını formdan bağlama
→ yenilenmiş kapsam/8 GET/KALI/görüntüsüz planı inceleme → açık onay → rapor/export.
Geçici kabul URL'leri kalıcı demo değildir. Gerçek program aktif testi açılmadı.

---

# Hesap tanıtımı ve belge edinim teşhisi — ara kayıt / 2026-10-11

Başlangıç `d53c112`; bu bölüm **tam ürün teslimi değildir**. Mevcut özel
sözleşmesiz sahiplik öğrenme, yeni native Kali kabulü ve HackerOne adaptörü
bitmedi. Aşağıdaki d53c112 paket kanıtı tarihsel kalır; yeni koşu sayılmaz.

## Uygulanan dar bölüm

- `account_registration.py`: mevcut 0600 v2/KALI Bearer dosyasını, ham değeri
  UI/bridge'e taşımadan, kaynak doğrulaması sonrası özel control alanında projeye
  bağlı kopyalar. Kaynak/origin/iki ayrı oturum sözleşmesi korunur. Kalıcı audit
  kaydı silinen kaydın legacy dosyaya geri düşmesini önler; diğer projeye bu özel
  kayıt verilmez. Eski global dosya sadece kaydı olmayan projelerde uyumluluk için
  kalır. Yeni audit olayında path/credential yok. Import gerçek kimlik testi değildir:
  UI `PENDING_LIVE_IDENTITY` gösterir, credential geçerliliğini uydurmaz.
- Mevcut operator-scope Tauri/API hattında register_accounts işlemi. İlgili
  projenin pending önerileri supersede olur, kaynak yeniden okunur, yeni öneri ve
  ayrı onay gerekir. Import hedefe istek göndermez. Sohbet başka projeye taşınmışsa
  import reddedilir; wire guard kayıtlı projenin kaybını/değişimini reddeder.
- Sohbet formunda özel dosya yolu (içerik değil); geçmişe path yazılmaz. Keşif
  sonucundan aynı konuşmada yeni plana devam düğmesi eklendi; bu sadece yeniden
  yorumlama, otomatik yürütme değil. Native UI bu tur henüz doğrulanmadı.
- Mevcut `Actor.OPERATOR` enum'da yoktu; üç TaskService audit çağrısındaki sessiz
  hatayı gerçek `Actor.HUMAN` ile düzelttim. Gate/onay semantiği değiştirilmedi.
- Statik JS-only HTML için genel `DYNAMIC_CONTENT_REQUIRED`; program adı/URL'si
  hardcode edilmedi. Belge okuma hata/bağlı belge hata halinde de
  `program.rules_read`, requires_approval=false; araştırma yetkisi istemez.
  Bu bir teşhis düzeltmesidir, dinamik renderer/adaptör değildir.

## Yeniden ölçülen kanıt

- İlk etkilenen hesap/keşif alt kümesi **43 geçti/27 atlandı**,10.79s.
- İlk tam çevrimdışı **3211 geçti/1 başarısız/131 atlandı**,285.55s. Yeni UI'deki
  örnek dosya yolu mevcut statik UI kuralına takıldı; placeholder açıklayıcı metne
  çevrildi, assertion kaldırılmadı. Sonraki tam koşu **3212 geçti/0 başarısız/131
  atlandı**,279.08s (`/tmp/nova-80-offline-final.log`). Son savunmacı proje-bağı
  eki bu koşunun modül yüklemesinden sonra geldi; son etkilenen sınır koşusu
  **87 geçti/0 başarısız/12 atlandı**,43.56s (`/tmp/nova-80-boundary-corrected.log`).
- Proje taşıma testinin ilk ek koşusu 86 geçti/1 başarısız/12 atlandı: test arşiv
  API'sinin ilişki taşımayı kabul edeceğini varsaymıştı, oysa mevcut API zaten400
  veriyor. Assertion400 korunup disposable DB'de out-of-band değişim ayrıca test
  edildi. Hesap kayıt paketi son **11 geçti**,1.38s. Bunlar dosya/SQLite ve gerçek
  loopback HTTP API testleri; gerçek Chrome/Kali veya native GUI değildir.
- TypeScript başarılı; Node mock/controller **10 geçti/0 başarısız**; importun
  yeni öneri üretmesi, yürütme yapmaması ve path'in geçmişe girmemesi kontrol edildi.
  UI statik paketi **127 geçti**. Sayılar örtüşür, toplam olarak sunulmaz.
- İki gerçek dış belge GET'i: `https://hackerone.com/1win_com?type=team` ve
  `https://hackerone.com/security`,2026-10-11 18:06:54–55 UTC. İkisi JS kabuğu;
  Nova DYNAMIC_CONTENT_REQUIRED, rules_read, requires_approval=false, aday0.
  Resmî guidelines Codex in-app Browser'da girişsiz okunabildi; ilk programın
  scope tablosu6 satır ayrıca görüldü. Bunlar Nova dinamik edinim kabulü değil.
  Hiçbir program hedefinde aktif istek/login/anti-bot aşma yok.
- `PROGRAM_DOCUMENT_ACCEPTANCE.md`: üretim çıkarıcısından bağımsız, resmî görünür
  içerikten seçilmiş A10/B7 madde. İki statik çıktı bu maddeleri edinim eksikliği
  nedeniyle üretemedi; yanlış dahil aday0, yanlış yorum **değerlendirilemedi**.
  Başarılı semantik kabul veya bütün hükümlerin incelendiği iddiası yok.

## Açık iş / sonraki sıra

1. Uygulamadan kimlik ve sahiplik edinimini, önceden verilen kayıt/kimlik
   digest'lerini zorunlu olmaktan çıkararak mevcut ortak kanıt algoritmasına bağla.
   Alan eşlemesi gerçek yanıtla doğrulansın; kendi nesne listesi/nesne/sahiplik ve
   özel erişim kanıtı olmadan CONFIRMED yok. Şu an bu özel girdiler hâlâ gerekli.
2. Mevcut UI import/devam yolunu son embedded NovaAcceptance paketinde, yalnız
   izole DB/control ve owned Kali uygulamalarında pozitif/fixed/shared,
   export/restart/replay ile doğrula. Bu ara kayıtta yeni build/native kabul/
   `/Applications/Nova.app` güncellemesi yapılmadı; önceki kurulu paket korunuyor.
3. Yeniden kullanılabilir HackerOne/platform acquisition adaptörü, resmî bağlı
   belgeler ve kullanıcı kontrollü oturum bağlantısı. Yukarıdaki bağımsız beklenti
   listesini genişletip gerçek çıktıyla omission/false inclusion/misinterpretation
   ölç. Codex tarayıcısını Nova'nın çalışma zamanı bağımlılığı yapma.
4. `PRODUCT_REQUIREMENTS.md` kalıcı ürün sözleşmesi ve sıralı backlog. Hesap
   kalitesi: storage/cache/service worker/logout/expiry/200-error gerçek matris ve
   opsiyonel ikinci motor henüz yok. Yeni browser/profil yeni kota yaratmaz;
   hipotez gerektirmeden ek kontrol trafiği eklenmez. Mevcut JSON/Bearer cookie
   temizliği cookie-login desteği olarak sunulamaz.

Kullanıcı DB/control/emergency/backup, Burp ve kullanıcı süreçleri korunur.
Migration, model kurulumu, Viewer geliştirmesi veya yeni açık sınıfı yok.
GitGuardian **açık/doğrulanmamış**. Aralıklı startup ve temiz ortam taşınabilirliği
çözülmüş sayılmadı. Değişiklikler normal PRIVATE checkpoint commit/push içindir;
force push yok. Tamamlanmamış işleri teslim edilmiş olarak etiketleme.

---

# Keşif → ayrı hesap onayı ürün akışı — 2026-10-11 / başlangıç `189571a`

Bu bölüm tamamlanan turun güncel kaydıdır; aşağıdaki kota checkpoint'i tarihsel kalır. PRIVATE depo: https://github.com/MetehanGuven/nova.

- Program kaynak koşulları, daha dar operatör GET/bütçe/aralık/süre/aday tercihleri ayrı. Yeni proposal/policy kimliği önceki öneriyi supersede eder; yeniden açık onay gerekir. Belirsiz/unsupported kaynak koşulları operatör tercihiyle izin olmaz.
- Kali'de tek anonim giriş GET'i, bounded HTML/JSON açık bağlantı adayları; yalnız kaynakta açıkça listelenen URL'ler döner, bağlantılar takip edilmez. Aynı sohbet/kaynak revizyonundaki aday ve özel source-bound sahiplik sözleşmesiyle ayrı sekiz bacaklı hesap planı. Ortak kalıcı kota, güncel gönderim denetimi ve FindingGate yeniden kullanılır; yeni bulgu algoritması/yeni açık sınıfı yok.
- Dar sınır: mevcut v2/KALI özel hesap sözleşmesi önceden operatör tarafından sağlanmalıdır. Form bu sözleşmenin sahiplik teyidini alır; bilinmeyen bir adayın sahipliğini/etkisini kendisi çıkarmaz veya yalnız checkbox ile kanıt icat etmez. Arbitrary keşif/crawling/dış hedef yok.
- İki gerçek kusur kabulde yakalandı ve düzeltildi: ChatStore yeni discovery alanını düşürüyordu; DOM metin decode'u option value/ARIA attrs alanlarını siliyordu. Geçmiş adayları korur ama eski öneriye yürütme yetkisi vermez.
- Son çevrimdışı regresyon **3196 geçti /0 başarısız/131 atlandı**,284.78s (`/tmp/nova-79-offline-final.log`). Node mock/controller **9 geçti/0 başarısız**; eski bridge parametreleri ve Viewer metni beklentileri güncellendi, option/ARIA davranış testi eklendi. Önceki3195/131 ve10/2 alt kümeleriyle toplanmaz.
- Gerçek Kali/üretim HTTP **2 geçti/10 deselected**,595.40s (`/tmp/nova-79-kali-final.log`): bağımsız receipts kusurlu + notebook fixed. Her birinde keşif1+araştırma8=9; owner2/other4/anonymous3; cookie0/excluded0. Pozitif CONFIRMED, negatif NO_FINDING. Eksik sahiplik, superseded öneri ve restart/replay ek istek üretmedi. İlk discovery alanı KeyError koşusu korunur, başarı sayılmaz.
- Son embedded engine + release app build başarılı (`/tmp/nova-79-rebuild.log`). Native izolasyon kökü `nova-acceptance-a69th9u1`. İlk native form kusuru ve süre dolan ilk fixture kaydı korundu; ilk fixture total0. Clipboard timeout(-10005) sonrası native AX setValue çalıştı; bir ScreenCaptureKit -3811 hatasından sonra durum okunarak devam edildi.
- **Native pozitif doğrulandı:** kaynak/form → tek GET keşif →2 aday →sahiplik teyidi/yeni plan →ayrı onay →Kali8 gözlem/1 CONFIRMED, aynı sohbet. Task `task-program-ba3101b2cb25`; receiver toplam9=owner2/other4/anonymous3, cookie0/excluded0. Kesilmiş onay gerçekten yürümüş; tekrar gönderilmedi. Markdown/JSON export native düğmelerden kaydedildi; private credential eşleşmesi0.
- **Native negatif doğrulandı:** notebook fixed, keşif1+ayrı onaylı hesap8=9; owner2/other4/anonymous3, cookie0/excluded0; `task-program-109ed50d1722` COMPLETED/8 gözlem/0 bulgu/NO_FINDING. İki projenin toplam dört Markdown/JSON export dosyası native düğmelerden üretildi; mevcut private credential eşleşmesi0. Bu native akışlar API testinden ayrı, gerçek Tauri→embedded engine→Kali Chromium yürütmesidir.
- **Tam kapat/aç:** app/backend süreçlerinin yokluğu kontrol edildi, aynı paket/profil yeniden açıldı; pozitif ve negatif raporlar native sohbetten geri geldi. Dört kalıcı sonuç hash'i ve18 permit değişmedi; negatif receiver9 kaldı, eski proposal ID/actionability yok, audit zinciri geçerli. `restart-verification.json` ve alıcı ölçümleri yalnız izole kabul kökünde. Native UI'de eski onay düğmesi yok; crafted replay reddi ayrı gerçek Kali/API testindedir.
- **Kurulum:** normal build'in resource imzası doğrulama hatası, dağıtım kopyasının ad-hoc yeniden imzalanmasıyla giderildi; `codesign --verify --deep --strict` başarılı. `/Applications/Nova.app` güncellendi; önceki bundle `/Applications/Nova.app.previous-20261011-153607` korundu. Kurulu bütün dosyalar son imzalı build ile birebir eşit. İzole kabul farklı bundle kimliği/imzası nedeniyle native dosyanın tüm SHA'sı farklıdır; buna karşılık16 native kod bölümü ve69 motor dosyası eşleşir. İmza farkı byte-identik kabul diye sunulmaz.
- Kurulu native SHA256 `c12ed5b4275cb66adc969feec776234426bec65a9f5ab68a7bdad8b66db0bd60`; embedded engine SHA256 `64d4c34379add57542b991d5c063bb4ed5a545c030e55254874a42fa1fd5767d`. Binary'ler Git dışında, kaynak başlangıç189571a + bu teslim diff'i. Kullanıcı profili kurulum kabulü için açılmadı; yalnız NovaAcceptance kullanıldı.
- Diff kontrolü ve değişen26 kaynak/test/belge dosyasında secret-pattern taraması temiz. Normal PRIVATE main commit/push; force push/geçmiş yeniden yazma yok. Kaynak kodun yeniden tam tarama veya dış program yeteneği kazandığı iddiası yok.
- Kullanıcı DB/control/emergency/backup, Burp ve kullanıcı süreçlerine dokunulmadı. Migration yok. İlk aralıklı startup hatası, temiz ortam taşınabilirliği ve GitGuardian resmî olay eşleşmesi açık/doğrulanmamış kalır.


## Kullanım ve gerekli girdiler

1. Soldan proje açıp `http://127.0.0.1:<program-belgesi-portu>/program programını oku ve Kali Browser ile yerel hedefte araştırma yap` mesajını gönderin. Program belgesi Mac'ten okunur; onaylı hedef URL'leri Kali içindeki owned loopback uygulamasına aittir. 8080 Burp proxy'si hedef değildir.
2. Kaynak açık kapsam/yasaklar/read-only izin ve mevcut hesap sözleşmesi digest'ini içermeli. Hesap/nesne sahipliği, kimlik ve özel kayıt digest'leri, JSON pointer'lar ve iki test hesabının girdileri `docs/ACCOUNT_BOUNDARY.md` / `docs/KALI_BROWSER_DELIVERY.md` sözleşmesiyle önceden özel kontrol alanına sağlanmalı; sohbetten credential alınmaz.
3. Formda `Sınırlı keşif` + onaylı açık giriş + daha dar toplam kota/aralık/süre → `Sınırları uygula ve yeni planı incele` → ayrı `Başlat`. Kaynakta desteklenmeyen önemli koşul varsa durur.
4. Keşif raporu geldikten sonra aynı mesajı aynı sohbetten yeniden gönderin. Aday seçin, kaynakla bağlı sahiplik sözleşmesini doğrulayın, yeni planı oluşturup ayrıca onaylayın. Sözleşmesi eksik/farklı aday reddedilir; checkbox yeni sahiplik kanıtı icat etmez. Tek aday için sekiz read-only GET; ortak toplam keşif dahil en az9, kaynak sınırını aşamaz.
5. Raporun Markdown/JSON düğmeleri yalnız mevcut proje sonucunu dışa aktarır. Dış programlarda aktif araştırma, genel crawling, otomatik sahiplik/etki çıkarımı, SQLi/XSS ve yeni açık sınıfları desteklenmez.

---

# Devam eden ortak kota aşaması — 2026-10-09 / başlangıç `5ba62f3`

**Kısmi uygulama checkpoint'i; yeni bütünleşik ürün teslimi tamamlanmadı.**
Kullanıcının ekli talimatındaki operatör sınırları, keşif → aday → yeni onay,
native paket kabulü ve kurulu uygulamayı güncelleme işleri hâlâ bekliyor.
Önceki paketli kabul aşağıda tarihli eski kanıttır; bu turun GUI kabulü değildir.

- Sunucu kaynak origin'inden kota binding'i üretir; compiled policy hash'ine girer. Aynı kaynak veya onaylı hedef origin'leri kesişen kalıcı politikalar ihtiyatlı birleşir. Kaynak yolu/query, proje, hesap veya session değiştirmek aynı kotayı sıfırlamaz. Farklı origin aliasları ve genel platform program kimliği otomatik çözümlenmiş değildir.
- Mevcut `program_policies`, `research_sessions`, `network_send_permits` kullanılır; migration yok. Eski kaynaklı Kali politikaları da ortak kullanıma dahil edilir. Önceki en dar yöntem/bütçe/concurrency ve en uzun aralık korunur; otomatik kota yenileme/yükseltme yok. Bütün hesapları birlikte sınırlamak ayrı hesap kotasından daha ihtiyatlıdır; ayrı hesap kotası konfigürasyonu henüz yok.
- Sayım ve son karar mevcut GuestSendAuthority BEGIN IMMEDIATE transaction'ında; izin/bütçe/audit transaction'ı korunur. UNKNOWN concurrency slotunu tutar; tüketilmiş NOT_SENT de toplamdan düşülmez. Pacing ön kontrolü izin değildir, gönderim kararı tekrar denetlenir. TTL/500ms ve sandbox değişmedi. Bu hat mevcut Kali hesap bacağında bir experiment/bir permit sözleşmesine dayanır; gelecekte keşif de her gönderime ayrı kayıt kullanmalı.
- Plan açıklaması ve mevcut rapora ortak kotanın kapsamı, tüketilen karar sayısı ve sınırları eklendi. Bu sayılar alıcıya ulaşmış istek sayısı diye sunulmaz. Yeni keşif veya bulgu sınıfı yok.
- Yerel sayaç/transaction hedefli son koşu: **23 geçti /11 atlandı**,13.38sn (`/tmp/nova-78-targeted-final.log`). İki eşzamanlı kampanyada bütçe/aralık/UNKNOWN nedeniyle bir gönderim, diğerine ret. Aralık testinde bekleme sonrası ikinci alıcı zamanı >=1sn; yeni session/restart daha yüksek teklif kotayı yükseltmedi. Kaynak origin değişip onaylı hedef aynı kalınca kullanım korundu. Bunlar limit katmanı ve gerçek HTTP alıcısıdır; tam Gates/gerçek Kali kanıtı değildir.
- **Gerçek Kali/API:1 geçti**,297.56sn (`/tmp/nova-78-kali-quota.log`). Owned fixed notebook, izole DB/control: ilk kampanya8=owner2/other4/anonymous2, cookie0/excluded0, NO_FINDING. Backend restart + yeni politika/session kampanyası FAILED/0 gözlem, hedefe ek0; audit source_request_budget. Replay ek0. Test kaynak-origin ortaklamasıyla başladı; daha sonraki eski-policy ve aynı-hedef/yeni-source sertleştirmeleri ayrıca hedefli test edildi.
- İlk hedefli sandbox koşusu bind PermissionError nedeniyle9 fail/6 pass/11 skip; dış sandbox izniyle geçti. Yanlış rapor test dosyası adıyla bir komutta test çalışmadı; sonuç sayılmadı. Önceki15/11 ve22/11 koşuları son hedefli sayıyla toplanmaz.
- Son tam çevrimdışı **3186 geçti /0 başarısız/129 atlandı**,284.04sn (`/tmp/nova-78-offline-final.log`). Önceki3185/129 ile toplanmaz. Son küçük manual-source uyumluluk düzeltmesi bu koşunun importundan sonra geldi; ayrıca **6 geçti/1 atlandı**,4.86sn (`/tmp/nova-78-legacy-targeted.log`) ile doğrulandı. Bu koşular gerçek Kali/native değildir; kalan atlanan testler başarı sayılmaz. Test süreçleri tamamlandı.
- İlk aralıklı FAILED/0-gözlem kök nedeni açık. Bu Kali koşusu kategori hatası üretmedi; sonraki başarı çözüm sayılmaz. Native araç denenmedi; eski native sorununa yeni teşhis iddiası yok.
- Diff/secret pattern taraması8 kaynak/test/belge dosyasında temiz; normal PRIVATE main ara commit/push. Ham credential veya kullanıcı çalışma verisi stage edilmez.
- Henüz yeni .app build/native kabul/kurulum yapılmadı. `/Applications/Nova.app` değişmedi. Kullanıcı DB/control/emergency/backup, Burp ve kullanıcı süreçleri korunur; dış aktif hedef yok. GitGuardian açık/doğrulanmamış.

## Kaldığı yerden devam sırası

1. Son test süreçlerini/loglarını ve Git durumunu kontrol et; mevcut kota çalışmasını yeniden uygulama.
2. Program izni/önemli çözülemeyen koşul ile operatörün daha dar bütçe/süre/hedef tercihini ayrı sözleşme ve sohbet formuyla tamamla. Eksik sayı otomatik yasak veya sınırsız izin olmasın; değiştirilmiş plan yeni onay istesin.
3. Mevcut Kali gönderim hattıyla yalnız onaylı yerel giriş/API dokümanından bounded aday çıkarımı; keşif ve hesap planı ayrı hash/onay. Sahiplik tahmin edilmesin. Aday/araştırılmayan alanlar mevcut rapora bağlansın.
4. İki bağımsız uygulamada yeni native sohbet kabulü, redakte export/restart/replay; sonra son embedded paket build'i kabul edilen binary ile karşılaştırarak eski bundle'ı koruyup kur. Bu işler tamamlanmadan yeni bütünleşik sürümü kurulu/bitmiş gösterme.

---

# Kaynak kısıtları ve bağımsız uygulama kabulü — 2026-10-09 / başlangıç `167d14b`

**EVET:** son gömülü motorlu NovaAcceptance sohbetinden canlı Viewer olmadan
bağımsız owned Kali uygulamalarında pozitif ve negatif araştırma/rapor doğrulandı.
Bu, dış programda aktif araştırma veya genel bug bounty yeteneği kabulü değildir.
PRIVATE origin: https://github.com/MetehanGuven/nova. Migration yok.

## Kaynak ve ürün değişiklikleri

- GitHub resmî `https://bounty.github.com/` + `/scope`, `/targets`, `/rules` yalnız belge GET'leriyle edinildi; dış aktif hedef yok. Native sohbet 2026-10-08 14:45 UTC'de dört kaynağı URL/zaman/hash ile gösterdi. Bundle SHA256 `5c08c0529cc4a5c851484e1e119e10cb8b0566d5b015d2895a6965902fa02a97`.
- Desteklenen açık prose içinde 8 alt-alan ifadesi ve 24 istisna; hesap/traffic koşulları kaynak konumuyla belge gözlemi olarak tutulur. Bu sayı bütün ifadelerin derlenmiş izin olduğunu göstermez. Sayısal hız/concurrency/metot sözleşmesi yok; farklı-origin bağlı hükümler okunmuş/güvenilir sayılmaz. Sonuç CLARIFICATION_REQUIRED; link/operatör girişi dış hedef yetkisi değildir.
- İlk native inceleme nav/footer ve istisnaların yanlış kapsamda görünmesini ortaya çıkardı. Nav/footer atlama, EXPLICIT-only kapsam özeti ve açık prose istisnaları düzeltildi; doğru wildcard/dışlama kartı native doğrulandı. İlk hatalı inceleme silinmedi. Genel doğal dil politika derleyicisi iddiası yok.
- Dört açık kaynak alanı (`HTTP methods`, `Minimum request interval`, `Maximum concurrent requests`, `Total request budget`) compiler execution_constraints ve politika hash'ine bağlandı. Yalnız GET/HEAD, concurrency1, bounded budget; eksik/çelişen koşullar kapalı. Hesap planı GET ve en az8 ister. Yeni job öncesi pacing ve GuestSendAuthority transaction'ında güncel denetim; UNKNOWN concurrency slotunu tutar. TTL/500ms genişletilmedi, belirsiz işlem tekrar edilmez. Sınırlar kampanya/session bazındadır; dış programın global/hesap kotası çözülmedi.
- Nova lab üreticisinden bağımsız SQLite `receipts` ve WSGI `notebook`: rastgele yollar/kimlikler, sahiplik uygulama depolamasından operatör sözleşmesine aktarılır. Üretim bu test modülünü import etmez; ortak FindingGate/kanıt algoritması değişmedi. Sahiplik ve beklenen erişim laboratuvar sahibinin beyanıdır; dış programda otomatik etki çıkarımı değildir.
- İlk paketli guest gönderiminde ayrıntısı kaybolan hata için yalnız allowlisted stage/channel/category audit eklendi; ham hata/credential yazılmaz. Güvenlik, TLS, timeout veya retry gevşetilmedi.

## Son paketli native kabul — yalnız `nova-acceptance-hnkfioiv`

Kaynak/kapsam/GET-100ms-concurrency1-budget8/KALI-headless kartları görüldü;
açık onaylar native araçla tıklandı. Pozitif çalışma kesinti sırasında tamamlandı;
yeniden başlatılmadı, sonuç daha sonra native UI/SQLite/alıcıyla doğrulandı.

| Koşu | Gerçek Kali alıcısı | Aynı sohbette rapor |
|---|---|---|
| SQLite receipts kusurlu — `task-program-87b875e9fbde` | 8: owner2/other4/anonymous2; cookie0/excluded0; en küçük aralık20648.695ms | 8 gözlem, CONFIRMED1;209706ms |
| WSGI notebook düzeltilmiş — `task-program-29bf08460b5e` | 8: owner2/other4/anonymous2; cookie0/excluded0; en küçük aralık20350.749ms | 8 gözlem, NO_FINDING0;207082ms |

- Aralıklar alıcı monotonic zamanlarından ölçüldü; bu yavaş seri koşular tek başına saldırgan hız/bütçe sınır testleri değildir. Negatif limit testlerinin kapsamı aşağıdadır.
- İlk operator `/excluded` ekleme reddedildi ve hedef0 ölçüldü. Eski yanlış/başarısız kayıtlar korundu.
- İki rapor Markdown+JSON native düğmelerle export edildi. Her koşunun kendi özel test credential değerleriyle bellek içi karşılaştırmada export eşleşmesi0. Ham özel kayıt dışa aktarılmadı.
- 2026-10-09 yaklaşık07:32 UTC: app ve backend tamamen kapatıldı (süreç listesi boş), aynı izole paket açıldı. İki rapor ve ilk FAILED sonuç byte-identical; eski Başlat düğmesi yok. Canlı negatif alıcı8'de kaldı. Pozitif fikstür daha önce normal kapanmıştı; onun korunmuş alıcı kaydı8, restart sırasında canlı pozitif ölçüm iddiası yok.
- Açık API replay reddi ayrıca gerçek Kali/API matrisinde ölçüldü; native UI'da olmayan düğmeye tıklanmış gibi sunulmaz. İzole DB'de Viewer audit olayı0; sahte ready yok.
- Native araç bir kez ScreenCaptureKit -3811/-10005 hatası verdi; durum okuması başarılıydı. Bir typeText girdisi eksik iletildi ve desteklenmeyen mesaj olarak kaldı; tam metin setValue ile doğrulanıp gönderildi. Bunlar araştırma sonucu sayılmadı.

## Korunan başarısızlık / açık kök neden

`task-program-7e843164c2ae` (2026-10-08 14:49–14:50 UTC) FAILED/0 gözlem;
hedef0, permit REGISTERED/NOT_SENT, guest blocked_requests1 ve BrowserExecutionError.
Ham istisna kaybolduğu için kök neden kesin değil. Sonraki başarı çözüm sayılmaz.
Yeni kategorik tanı ile sonraki iki native koşu geçti, tanı hatası üretmedi.
Public TLS sertifikası strict verify geçti; TLS kök neden iddiası yok. İlk kayıt ve
rapor korunur. Önceki aralıklı ChromeStartupError da ayrı açık kalır.

## Test/build kanıtı — örtüşen koşular toplanmaz

- **Son tam çevrimdışı:3180 geçti /0 başarısız/128 atlandı**,287.84sn; `/tmp/nova-77-offline-delivery.log`. Son üretim tanı eki dahil. Live opt-in'ler kapalı; suite unit/mock ve yerel transport testleri içerir, gerçek Kali/native kanıtı değildir. Atlananlar başarı sayılmaz.
- Tanı/hedefli:37 geçti/26 atlandı,10.76sn (`/tmp/nova-77-diagnostic-targeted.log`). Önceki70/9 ve3179/128 koşularıyla toplanmaz.
- Gerçek yerel HTTP alıcı limit-validator testleri: yasak metot0; interval/budget/UNKNOWN önceki1 korunur, yeni0; izinli2. Bu helper testleri tüm Gates veya Kali negatif metot/bütçe kabulü değildir. Pacing/STOP/UNKNOWN hedefli koşu8 geçti/6 deselected (`/tmp/nova-77-source-pacing.log`).
- **Gerçek Kali/API bağımsız matris:6 geçti/7 deselected**,1386.22sn (`/tmp/nova-77-kali-independent.log`): receipts/notebook kusurlu-düzeltilmiş çiftleri CONFIRMED/NO_FINDING; notebook shared ve receipts ambiguous INCONCLUSIVE. Her biri8=owner2/other4/anon2, cookie0/excluded0. API restart/replay ek0; değiştirilmiş kanıt reddi. Koşu pacing/son HTML düzeltmesi öncesi başladı; son paket kabulü yukarıda ayrıdır.
- **Gerçek Kali/API kesme:4 geçti/15 deselected**,487.67sn (`/tmp/nova-77-kali-revocation.log`): STOP/EMERGENCY/source/approval sonrası önceki2owner korunur, yeni0; cookie/excluded0. Son kaynak/kısıt uygulamasıyla, tanı eki öncesinde. Native değildir.
- Bu tur gerçek Burp yürütmesi veya yeni host Chrome kabulü yapılmadı. Dış hedef aktif trafik yok.
- Son embedded engine + Tauri release app build başarılı (`/tmp/nova-77-engine-diagnostic.log`, `/tmp/nova-77-build-diagnostic.log`). Kabul paketi kaynak kimliği:167d14b + bu teslim diff'i; native SHA256 `1488241e0944ef04c1dccc7436a159d5da944c8ef58a2565fddc5aa836ef64aa`; engine SHA256 `9a040195e61458cc44325f8c5787b5f2a1f083b3b5bfe1ffab55427b91fa96d2`.

## Teslim sınırları

[RESEARCH_READINESS.md](RESEARCH_READINESS.md) kaynak/kurallar/plan/hesap/kanıt
uygulama ve açık şartlarını içerir. Eksik resmî hükümler ve global kotalar, gerçek
program sahiplik/etki kanıtı ve aralıklı başlangıç/gönderim kök nedeni çözülmeden
bu yerel kabul genel dış araştırma yeteneği diye sunulamaz. Viewer ve temiz ortam
taşınabilirliği ertelendi. GitGuardian **açık/doğrulanmamış**, OAuth/kapatma yok.
Kullanıcı DB/control/emergency/backup, Burp ve `/Applications/Nova.app` korunur.
Owned kabul app/backend ve negatif fikstür normal kapatıldı; kayıtlar silinmedi.
Diff ve değişen19 dosya secret pattern/özel test credential taraması temiz;
normal PRIVATE main commit/push için yalnız kaynak/test/belgeler seçilir.

---

# Görüntüsüz Kali araştırması teslimi — 2026-10-08 / başlangıç `3994d7a`

**EVET:** son gömülü motorlu NovaAcceptance paketinde canlı Viewer olmadan mevcut
owned Kali hesap araştırması ve aynı sohbette rapor doğrulandı. Bu, genel dış
bug bounty araştırması veya yeni açık sınıfı kabulü değildir. PRIVATE origin:
https://github.com/MetehanGuven/nova. Önceki çalışmalar ve başarısız kayıtlar korundu.

## Değişiklikler

- `HEADLESS_RESEARCH_V1`: sunucu önerisi/execute isteği, KALI ortamı, kalıcı insan attestation'ı ve derlenmiş politikanın `execution_constraints` hash'i birlikte bağlı. Eksik/eski/farklı mod reddedilir; her gönderim güncel bağı denetler. Viewer-ready/ack taklidi yok. Viewer kapanması bu modda yetki iptali değildir; IP/terminalin görünürlük sözleşmesi korundu. Kali kimliği, supervisor, Gates 0–6, kaynak/politika/onay, tek kullanım, bütçe, STOP/EMERGENCY ve redaksiyon değişmedi; Mac/Burp fallback yok.
- Mevcut rapor hattı ortam/mod, süre, kalıcı gönderim sonuçları, kaynak/kanıt/plan/engeller ve tamamlanma ayrımını içerir. Bilinmeyen alıcı toplamı/model maliyeti uydurulmaz. `POST /api/task/export` yalnız task+conversation+project bağındaki kayıtlı bitmiş sonucu okur; Markdown/JSON'u profilin exports dizinine 0600 yazar, yeni araştırma/kaynak edinimi yapmaz. Başlangıç hatası da kalıcı FAILED raporu üretir.
- Paketli ilk denemede **FileNotFoundError / 0 istek** bulundu: PyInstaller modülleri paketliyor, fakat supervisor'ın guest'e aktaracağı ham Python kaynaklarını içermiyordu. `build_engine.py` gerekli 12 kaynağı artık veri olarak paketler ve byte eşitliğini doğrular. Bu kusur düzeltildi; ilk FAILED/0-gözlem raporu silinmedi, JSON export'u da doğrulandı.
- Yeni Viewer ayrımının metadata'sız eski politikalarda izinli proxyyi engelleyen uyumluluk hatası regresyonda bulundu ve düzeltildi. Yetki verisi yoksa görünürlük şartı korunur. Typed export komutu allowlist'e yalnız adıyla eklendi; genel shell/path/URL komutu eklenmedi. Migration yok.

## Son paketli native kabul — izole `nova-acceptance-s8hxvixm`

Yalnız bu profilin DB/control dizinleri, üç ayrı sohbet projesi ve owned Kali
loopback fikstürleri kullanıldı. Kaynak/kapsam ve KALI görüntüsüz açıklaması
onay kartında görüldü. Pozitif/negatif onaylar native araçla tıklandı. Paylaşılan
koşu kesinti sırasında tamamlanmış bulundu; tekrar başlatılmadı, native sonuç,
export ve gerçek sayaç doğrulandı (kesinti içindeki tıklama bağımsız gözlenmedi).

| Koşu | Alıcı sayacı | Aynı sohbet raporu |
|---|---|---|
| Kusurlu ledger | 8: owner2/other4/anonymous2; cookie0/excluded0 | 8 gözlem, CONFIRMED1; bağımsız yeni profil tekrarı ve FindingGate |
| Düzeltilmiş documents | 8: owner2/other4/anonymous2; cookie0/excluded0 | 8 gözlem, NO_FINDING0 |
| Paylaşılan documents | 8: owner2/other4/anonymous2; cookie0/excluded0 | INCONCLUSIVE/shared_resource_not_private, CONFIRMED0 |

- Üç başarılı görevde toplam 24 RESPONSE_RECEIVED makbuzu, **0 Viewer audit olayı**. Ayrı alıcı sayaçları yukarıdadır; permit tüketimi tek başına teslim diye sunulmaz.
- Pozitif ve negatifte tam app/backend kapanışı süreç listesinde doğrulandı; yeniden açılışta raporlar SQLite'dan byte-identical döndü, eski Başlat düğmesi yok ve canlı alıcı toplamı 8'de kaldı. Paylaşılan rapor da yeniden açılışta aynı hash ile döndü; fixture kapanış kaydı 8. Eski tekliflerin açık API replay reddi aşağıdaki gerçek Kali/API testlerinde ayrıca ölçüldü; native UI'da olmayan düğmeye tıklama yapılmış gibi sunulmaz.
- Native düğmelerle pozitif Markdown+JSON, negatif/paylaşılan JSON ve ilk FAILED JSON export edildi. Gerçek geçici credential değerleriyle bellek içi karşılaştırmada export eşleşmesi yok. Kanıt/özel içerik digest sınırı korunur. Tamamlanma süreleri pozitif227687 ms, negatif219335 ms, paylaşılan205873 ms.
- Owned fixture CLI süreçleri normal sona erdi; son izole app/backend ve test/build süreçleri kapalı. Kullanıcı DB/control/emergency/backup, mevcut Burp ve `/Applications/Nova.app` değiştirilmedi. Dış aktif hedef yok; Chrome sandbox kapatılmadı.

## Test/build kanıtı (örtüşen koşular toplanmaz)

- Son tam çevrimdışı: **3169 geçti / 0 başarısız / 118 atlandı**, 284.99 sn (`/tmp/nova-headless-offline-final.log`). Bunun ardından yalnız paket kaynaklarını ekleyen build değişikliği ve manifest-kaynak testi yapıldı: **1 geçti / 6 deselected**; uygulama mantığı değişmedi. Bu ek sayıyı tam koşuya toplamayın.
- Rapor/hesap hedefli koşusu: **31 geçti**, 108.26 sn; gerçek host Chrome ve API/unit karışımı, Kali/GUI değil. Mod/hash/export: **5 geçti**, 4.32 sn; worker başlatma mock, hedef trafiği0. Son full suite başlangıç-hatası rapor testini de içerir.
- Wire/Viewer/typed UI/mod hedefli regresyon: **169 geçti / 11 atlandı**, 32.63 sn; yerel proxy/TLS ve unit, gerçek Burp değil. Önceki 7-failure full kayıt metadata/typed komut hatalarının kanıtı olarak korunur; son full yukarıda temizdir.
- Bu tur gerçek **Kali/API** paylaşılmış kayıt + STOP/EMERGENCY/kaynak değişimi/kalıcı ret: **5 geçti / 16 deselected**, 726.89 sn (`/tmp/nova-headless-kali-controls.log`). Shared8/INCONCLUSIVE0; dört kesme senaryosunda önceki2 korunur, yeni0, cookie/excluded0. API restart/replay ek0. Koşu mod hash bağının son sıkılaştırmasından önce başladı; son hash bağı hedefli test ve yukarıdaki son paketli yürütmelerle doğrulandı. Bu 5 senaryo GUI veya gerçek Burp testi değildir.
- Son `.app` + embedded engine build başarılı (`/tmp/nova-headless-build-resources.log`, `/tmp/nova-headless-engine-resources.log`). Kabul kopyası native SHA256 `d84ce517caffb8084274718b6d95b4e3bca2de772a3dbb4c031a758022079b30`; engine SHA256 `8cdb75a17caac5ec52ee3c75c4ee8cb35364d34b8153287f1025d8c867d7a9d9`. Kaynak: `3994d7a` + bu teslim değişiklikleri; paket kimliği dosya hash'leriyle belirlenir.

## Kalan sınırlar / sonraki adım

- [Gereksinim–uygulama–kanıt tablosu](RESEARCH_READINESS.md): genel resmî program kuralları/metot-hız uygulaması, dinamik planlama, çok rol/tenant ve genellenebilir etki doğrulaması henüz bu dar yerel kabulün ötesinde kanıtlanmadı.
- Viewer ilk kare kusuru ertelendi; ilk aralıklı ChromeStartupError ve repo erişimsiz temiz ortam tam GUI taşınabilirliği açık. Gönderim kararı–ilk bayt yarış aralığı sürer; UNKNOWN otomatik tekrarlanmaz.
- GitGuardian **açık/doğrulanmamış**. Resmî olay eşleşmesi/kapatma veya yeni OAuth yapılmadı. Çalışma ağacı/diff ve yerel secret taraması sonrası normal PRIVATE push; kullanıcı verisi/build çıktıları commit edilmez.

---

# Kali hesap gönderim güvenliği — 2026-10-07 / başlangıç `374709d`

**Güvenlik düzeltmeleri doğrulandı; paketli Kali hesap kabulü açık.** PRIVATE depo: https://github.com/MetehanGuven/nova. Önceki çalışma korundu; migration yok.

- İki hesaplı Kali taşıyıcısı, v2/KALI kaynak sözleşmesi, dört özel profil/sekiz ayrı job ve canlı izin, ortak digest/assessment/FindingGate, sohbet ortam bağı uygulandı. Mac/Burp fallback yok. Özel girdiler job alanında; guest'ten yalnız digest kanıtı çıkar. Kapsam yalnız önceden tanımlı owned loopback kayıtlarıdır.
- **Onay iptali kök nedeni ve düzeltme:** guard, `requires_approval=False` bacaklarda kalıcı onay tablosunu okumuyordu. Şimdi tam session/experiment için DENIED başlangıç gereksiniminden bağımsız reddedilir. Onay gerekmeyen işte eksik kayıt veya başka deneyin reddi engel değildir. `ApprovalGate.deny()` mevcut GRANTED/CONSUMED satırını günceller; satır yoksa aynı deterministik anahtarla veto oluşturur. Ayrı kalıcılık testleri var. Kampanya insan onayı policy metadata/source hash'ine bağlıdır; approvals tablosunda kampanya satırı icat edilmedi. Policy lifecycle iptali tüm bağlı bacakları kapatır.
- **Gerçek Kali iptal kabulü:** önceki 2 owner isteği korunur; kalıcı ret sonrası üçüncü bacak ek hit **0**, toplam **2**, other/anonymous/cookie/excluded **0**. Audit `approval_denied`, kalıcı DENIED/NOT_SENT kararı; sonuç FAILED/kısmi, 2 gözlem/0 bulgu. Rapor kesilme nedenini ve önceki gözlemleri korur. API yeniden başlatıldığında aynı rapor; eski öneri 400/409, ek hit 0. Bu paketli GUI değildir.
- **CDP kapanış kusuru:** önceki başarısız koşuda NOT_SENT ile alıcı sayacı çelişti; CDP'yi Chrome'dan önce kesmek paused isteği serbest bırakabiliyordu. Interception owned Chrome kapanana kadar tutulur; kapanış ve continue aynı kilitte, geç gelen karar gönderilmez. İmzalı worker aktivasyonu navigasyondan önce beklenir; izin gerçek Fetch isteğinde tüketilir. TTL/500ms değişmedi. Gerçek host Chrome gecikmiş/reddedilmiş yetki ve navigasyon timeout/kapanış testlerinde alıcı **0**. Dispatch öncesi NOT_SENT; CDP continuation öncesinden itibaren belirsizlik UNKNOWN; otomatik retry yok. Son denetim–ilk bayt yarışı sıfırlanmadı; gönderilmiş istek geri alınamaz.

## Bu tur teyit edilen testler (örtüşen koşular toplanmaz)

- Hedefli son koşu: **53 geçti / 0 başarısız / 7 deselected**, 85.18 sn (`/tmp/nova-revocation-targeted.log`). İki gerçek host Chrome kapanış testi; yerel TLS/proxy sayaçları ve enjekte worker kimliği; kalan unit/API sözleşmeleri. Gerçek Burp testi değildir.
- Son gerçek Kali kalıcı ret koşusu: **1 geçti / 0 başarısız / 20 deselected**, 165.48 sn (`/tmp/nova-kali-revocation-live.log`), yukarıdaki sayaçlar.
- Önceki gerçek Kali/API matrisi **6 geçti / 1 başarısız / 11 deselected**, 1483.47 sn: kusurlu ledger 8 hit/CONFIRMED1; farklı yapıdaki düzeltilmiş documents 8/NO_FINDING0; paylaşılan 8/INCONCLUSIVE0. STOP/EMERGENCY/kaynak değişimi: önceki 2, devamı0. Cookie/excluded0; geçen senaryolarda API restart/replay ek0; değiştirilmiş kanıt reddedilir. Başarısız onay-ret senaryosu yukarıdaki son ayrı koşuyla düzeltildi; eski başarısız kayıt silinmedi, matris tek koşuda 7/7 diye sunulmaz.
- Son tam çevrimdışı regresyon: **3163 geçti / 0 başarısız / 118 atlandı**, 311.91 sn (`/tmp/nova-kali-security-final.log`). Eski masaüstü canlı testi artık explicit `NOVA_TEST_REAL_GUEST_BROWSER=1` ve izole guest root gerektirir; güvenlik assertion'ları korunur. Önceki 3157/1/117 koşusunda VM dosyaları var diye opt-in'siz default guest artifact deploy'una giren test hatası bu nedenle düzeltildi. Atlananlar başarı değildir.

## Son paket ve native GUI kabulü — ENGELLİ

- Gömülü motor + Tauri release `.app` build başarılı (`/tmp/nova-kali-security-build.log`), kaynak `374709d` + bu teslimin değişiklikleri. Native SHA256 `81aa685b80f540644e10992c1819891c6c98e3058e670604004696a9b7276095`; engine SHA256 `cb317616cf8757864ec59f1ce6f3b77e66b9f47238a64354e4d8846ab0dc31b9`.
- Yalnız izole `nova-acceptance-6thmwyhn/NovaAcceptance.app` DB/control kullanıldı. Native sohbetten owned program URL'si → kaynak/kapsam kartı (KALI, 8 GET, kaynak izleri) → açık onay gerçekten çalıştırıldı (2026-10-07 yaklaşık 14:25 Europe/Istanbul). Clipboard araç hatası `Computer Use server error -10005: Timed out waiting for the application to read the clipboard` sonrası native AX alan girişi çalıştı; crafted state veya konsol callback kullanılmadı.
- Viewer bootstrap/auth/ack ulaştı; `viewer.live_frame_visible` oluşmadı. Sohbet hata kaydı: `VIEWER_LIVE_FRAME_TIMEOUT: no visible live frame; terminal was not started; Kali task was not started`. Ardından Viewer düğmesi `VIEWER_BACKEND_START_FAILED No active research session.` gösterdi. Kök neden kesinleşmedi; capture tanısının kesilen sonucu elde edilemedi, başarılı sayılmaz.
- Gerçek Kali alıcı sayacı **toplam0/cookie0/excluded0**. İş başlamadı; paketli pozitif/negatif rapor ve kapat/aç Kali rapor kabulü **tamamlanmadı**. Eski öneri UI'da yürütülemez. API/Kali başarıları GUI kabulünün yerine geçmez. Failed kayıt korunur. Owned fixture sona erdiği doğrulandı; izole app menüden normal kapatıldı, app/backend süreçleri yok. `/Applications/Nova.app` güncellenmedi.
- Sonraki somut adım: aynı izolasyonla Viewer ilk görünür kare engelini teşhis etmek; sonra son pakette pozitif/negatif Kali sohbet raporu ve restart/replay kabulünü tamamlamak. İlk aralıklı ChromeStartupError ve temiz ortam GUI taşınabilirliği hâlâ açık.
- 25 değişen/yeni kaynak-belge dosyası için yerel credential/private-key/provider-token kalıp taramasında eşleşme yok; bu tam bir secret yokluğu garantisi değildir. Runtime/DB/build ürünleri stage edilmez. Kullanıcı DB/control/emergency/backup ve Burp süreci korunur; dış hedef yok, Chrome sandbox kapatılmadı. GitGuardian **açık/doğrulanmamış**.

---

# Nova devir notu — 2026-10-04 / `39d7729` sonrası

## Paketli negatif kabul — TAMAMLANDI

- Başlangıç HEAD `39d772948300416e485c171ef079c9cdc7d3b562`, çalışma ağacı temizdi. Önceki kusurlu GUI kabulü tekrarlanmadı.
- Aynı izole `nova-acceptance-x_iojkts/NovaAcceptance.app` içinde native sohbet → yeni owned program URL'si → kaynak/kapsam → açık onay → **8 gözlem / 0 doğrulanmış bulgu / NO_FINDING** görüldü (11:32 Europe/Istanbul). Alıcı: **8 toplam = sahip 2 + anonim 2 + diğer 4; cookie 0, kapsam dışı 0**. İki diğer-hesap nesne gözlemi HTTP403; yalnız HTTP200 üzerinden karar yok.
- Uygulama/backend tamamen kapandı (process listesiyle doğrulandı); yeniden açılışta negatif rapor SQLite'dan döndü, eski Başlat düğmesi yok, scope değişimi kapalı; hedef sayacı hâlâ 8. İzole host fixture sonlandırıldı. Son uygulama kapatma GUI çağrısı kullanıcı tarafından kesildi; nihai app kapanışı doğrulanmadı, başka kullanıcı süreçlerine müdahale edilmedi.
- Bu native kabul **39d7729 paketinde** yapıldı. Son yeni derlemede aşağıdaki gömülü motor başlangıcı doğrulandı; yeni paketle sekiz istekli GUI yeniden koşulmadı.

## Chrome başlangıcı — İLK HATANIN KÖK NEDENİ AÇIK

- Aynı gömülü motorla üç kontrollü blank-page normal başlangıç: 3/3 `ready` (2.85/1.57/1.36 sn). Dış `sandbox-exec (allow default)` başlangıcı: `ChromeStartupError`, `page_enable`, `chrome_nested_sandbox_denied`. Bu dış sandbox çakışması tekrarlanabilir; ilk native aralıklı hatanın aynı neden olduğu kanıtlanmadı. İlk FAILED/0-gözlem kayıtları korundu. Timeout artırılmadı, otomatik retry eklenmedi, Chrome sandbox kapatılmadı.
- Bu tur negatif native akışta clipboard/noWindowsAvailable hatası yaşanmadı. Araç hatası ve Chrome motor başlangıç hatası ayrı tutulur. Repo erişimsiz/temiz makinede tam GUI taşınabilirliği hâlâ **doğrulanmadı**.

## Kali Browser — GERÇEK TEK GÖNDERİM KANITI; HESAP KAMPANYASI KAPALI

- `guest/browser_client.py` ve `tools/kali_browser_transport.py`: yalnız Kali owned loopback kökeninde tek anonim GET. Mevcut supervisor, kalıcı job-before-start, worker boot/PID/start-time aktivasyonu, TLS pin/HMAC, Gates sonrası clearance/onay/politika/bütçe/STOP ve tek kullanımlık gönderim kararı yeniden kullanılır. Burp'tan yalnız güvenli job/receipt yaşam döngüsü paylaşılır; **Burp proxy kullanılmadı, süreç/ayarları değişmedi**.
- Ortak standart-kütüphane CDP istemcisi davranışı korunarak `guest/cdp_client.py` içine taşındı; Mac bridge aynı sınıfı yeniden export eder. Guest Chromium sandbox etkin, fresh profil, script/cache kapalı; yalnız tam URL+GET ana belgeye bir izin. Redirect/alt kaynak/tekrar reddedilir; body/kimlik bilgisi taşınmaz. Bir HTTP durum makbuzu güvenlik bulgusu değildir.
- İlk gerçek Kali denemesi **başarısız**, izinli hedefe 0 istek; host audit `envelope_expired`. Gates ile consume arasında yaklaşık 51 sn seri VMware hazırlığı ölçüldü. Süreyi büyütmeden Browser bootstrap tek özel aktarım ve artifact'ların gerçek baytlarını host'ta hash'leyen tek snapshot ile düzeltildi. Burp'un mevcut aktarım yolu korundu. İlk başarısız izole DB silinmedi (`pytest-583`).
- Düzeltme sonrası gerçek **Kali Chromium → Kali loopback** sayaç kabulü geçti: izinli **1/RESPONSE_RECEIVED**; kapsam dışı **0/NOT_SENT**; STOP **0/NOT_SENT**; kanal kararı reddi **0/NOT_SENT**; redirect ilk **1**, devamı **0**, tamamlanma `UNKNOWN`; replay ilk **1**, tekrar **0**. Gerçek supervisor/Chromium/TLS/sayaç; politika ve kanal-red hata enjeksiyonu test kontrollüdür. Bu doğrudan Gates/transport kabulüdür, paketli Kali sohbet veya Burp kanıtı değildir. Yalnız owned guest fixture/job'ları iptal edildi.
- Son izin/CDP devri/ilk bayt arasındaki yarış devam eder; STOP gönderilmiş isteği geri almaz. İzin teslim kanıtı değildir; belirsiz iş otomatik tekrarlanmaz.
- **Eksik:** guest hesabı/credential teslimi, dört profil/sekiz bacaklı bağımsız kanıt, digest redaksiyonu ve FindingGate/adapter/registry/Viewer bağları. Bu ilk anonymous teslim primitive'i hesap araştırmasına bağlanmadı. Kali Browser sohbet isteği açıkça yürütülemez; Mac Chrome/Burp fallback yok. Mac hesap araştırması çalışmaya devam eder. Ayrıntı: `docs/KALI_BROWSER_DELIVERY.md`.

## Bu tur test/build kanıtı

- Yeni host Chrome/TLS sınırı: **11 geçti / 0 başarısız / 1 deselected** (6 gerçek Mac Chrome, 5 salt sözleşme testi). Ek 3 mock/dosya bütünlüğü-supervisor testi **3 geçti / 0 başarısız / 12 deselected**; altered guest bytes ve job-path uyuşmazlığı reddedildi.
- Gerçek Kali opt-in: ilk koşu **1 failed / 11 deselected** (yukarıdaki expiry); düzeltme sonrası **1 passed / 0 failed / 11 deselected**, 183.20 sn, altı sayaç senaryosu. Yasak POST yerel sözleşme testinde reddedildi; gerçek Kali POST gönderilmedi.
- Etkilenen supervisor/izin/Browser/yerel kaynak paketi **154 geçti / 0 başarısız / 29 atlandı**. Tam çevrimdışı regresyon **3146 geçti / 0 başarısız / 108 atlandı**, 323.22 sn. Son üç yalnız test ekinin ayrı koşusu bu toplama dahil değil; örtüşen koşular toplanmaz. Canlı opt-in'ler çevrimdışı koşuda atlanır.
- Son TypeScript/Tauri + gömülü motor release `.app` build başarılı; son embedded engine blank-page `ready`. Kaynak `39d7729` + bu commit değişiklikleri. Native SHA256 `9f1a0a15af4718a5ecf5f3eec9c462be0528184ff27a1e35e8b70fae09b4a668`; engine SHA256 `b52d899f9a0f44d9d804baf5795117171371ad7c99c8691738f5e5bf6cd43ca9`. `/Applications/Nova.app` değiştirilmedi.
- Kullanıcı DB/control/emergency/backup korunur; migration yok. Dış hedef trafiği yok. GitGuardian olayının resmî eşleşmesi/kapanışı **açık/doğrulanmamış**. Sonraki iş, tek gönderim primitive'inden ayrı olarak guest hesap kanıtı/oturum sözleşmesini tamamlamaktır; o zamana kadar Kali hesap kampanyası kapalı kalır.

---

# Nova devir notu — 2026-10-04

## Yerel erişim kontrolü / oturum izolasyonu — `07f7622` sonrası

- Önceki çalışma korundu. Yeni keşif, dış hedef veya payload eklenmedi. İki hesabın karşılaştırması yalnız operatörün önceden tanımladığı tek `127.0.0.1` kökeni, üç açık URL ve bir nesne içindir. `docs/ACCOUNT_BOUNDARY.md` sözleşmesi; özel 0600 dosya, kaynak hash'i, insan onayı, Gates 0–6, canlı kaynak/politika kontrolü ve deney başına kalıcı tek-gönderim bütçesi gerekir. Yeni migration yok; v17 korunur.
- Dört ayrı Chrome profili; sahip/diğer kimliği doğrulanmadan nesne gönderilmez. Gerçek test Chrome'un Fetch header değişiminden sonra cookie yeniden ekleyebildiğini gösterdi: her bacak öncesi owned cookie jar temizlenip doğrulanıyor; bu JSON yeteneğinde script/cache kapalı. Chrome sandbox **kapatılmadı**. Ham kimlik/özel kayıt içeriği ve yansıtılan oturum değerleri executor/persistence/rapora çıkmaz; yalnız seçili digest kanıtı saklanır. HTTP 200 tek başına bulgu değildir. Kaynaklı sahiplik, anonim ret, açık kontrol, iki ayrı kimlik, bağımsız yeni profil tekrarı ve bütünlük birlikte gerekir. Genel dış-program IDOR testi iddiası yok.

### Bu tur toplanan test kanıtı (örtüşen koşular toplanmaz)

- Tam çevrimdışı regresyon: **3140 geçti / 0 başarısız / 101 atlandı**, 379.10 sn. Bu koşu son gizlilik düzeltmesini içerir; daha sonra yalnız başlangıç-hatası audit kaydı ve onun testi eklendi. Ek mock başlangıç-hatası testi **1 geçti / 0 başarısız / 25 deselected**. Tam suite bu audit-only ekten sonra tekrar çalıştırılmadı.
- `test_account_boundary_73.py`: **25 geçti / 0 başarısız / 0 atlandı** (son gizlilik düzeltmesiyle); 16 gerçek Chrome+üretim HTTP/API senaryosu, 9 yerel API/dosya senaryosu. İki JSON yapısında kusurlu hedef CONFIRMED, iki düzeltilmiş hedef NO_FINDING; paylaşılan/değişken/anonim erişilebilir/geçersiz/karışmış kimlik INCONCLUSIVE. Başarılı tam karşılaştırma 8 hit, geçersiz diğer kimlikte 5 hit ve nesne gönderimi yok; cookie taşıyan hit ve kapsam dışı hit **0**. Yansıtılan oturumlar persist edilmedi; kanıt değiştirildiğinde proof reddedildi.
- Gerçek Chrome sınır alt kümesi: **11 geçti / 0 başarısız / 29 deselected**. Yeni hesap senaryolarında STOP/session-global EMERGENCY/kaynak değişimi/sözleşme iptalinde ilk 2 hit korunur, sonraki hit **0**; redirect senaryosunda 6 izinli hit, dışlanan hedef **0**. Replay HTTP409, ek hit **0**. Onay öncesi kaynak/sözleşme/kapsam değişiminde toplam hit **0**. Bunlar gerçek localhost/Chrome veya açıkça belirtilen API testidir; Burp testi değildir.

### Native paketli kabul — kısmen tamamlandı

- Gömülü motorlu release `.app` derlendi. Yalnız kalıcı izole marker taşıyan `nova-acceptance-x_iojkts/NovaAcceptance.app` kullanıldı. Native GUI üzerinden proje → gerçek sohbet URL'si → kaynak/kapsam kartı → açık onay → Browser → aynı sohbette **8 gözlem / 1 CONFIRMED** görüldü (2026-10-04, yaklaşık 11:13 Europe/Istanbul). Alıcı: **8 hit, 0 cookie, 0 excluded**; audit: dört profil. Uygulama ve backend'in tamamen kapandığı process listesinde doğrulandı; yeniden açıldığında başarılı rapor ve önceki ChromeStartupError raporu geri geldi, eski Başlat düğmesi yok; alıcı hâlâ 8.
- İlk paketli ChromeStartupError/0-gözlem kaydı **silinmedi**. Yeni audit'li denemede hata tekrarlanmadı; başarılı ikinci deneme ilk hatanın çözüldüğü anlamına gelmez. Nedeni o ilk kayıttan kesinleşmiyor. Sonraki başlangıç hatası artık sabit kategori/stage ile audit'e kaydedilir.
- Düzeltilmiş hedefte native mesaj girişi araç engeline takıldı: `Computer Use server error -10005: Timed out waiting for the application to read the clipboard`; ayrıca `Computer Use server error -10005: noWindowsAvailable`. 2026-10-04 yaklaşık 11:20–11:24 Europe/Istanbul; araç `mcp__cua_repl`, model GPT-6 ailesi (kesin sürüm araca açık değil), request ID verilmedi. Sınırlı denemeden sonra duruldu; **paketli negatif kabul tamamlanmadı**, hedef sayacı 0; gerçek Chrome/API negatif kontrolü bunun yerine sunulmaz. İki owned fixture normal sinyalle kapatıldı, kullanıcı süreçleri korunur.
- Kabul paket kimliği: kaynak `07f7622` + bu commit'in kaynak değişiklikleri; native binary SHA256 `544acaafbd38aa588c7d8a8b4966376f07c11b95e81dcaca0db80cf0fffd3737`, embedded engine SHA256 `5ff45278895c6def88664ed54e332403cee3ceb4469a5371f80798f127e36e38`. Paket hash'i commit hash'inin yerine geçmez; build ürünleri Git dışında.

### Taşınabilirlik, sandbox ve kalan engel

- Repo dışında çalışma **repo bağımsızlığı kanıtı değildir**. Önceki aynı kaynak paketinin blank-page tanısında normal bundled engine CDP-ready; dış `sandbox-exec (allow default)` ve ayrıca repo-okuması yasak profilde `page_enable / chrome_nested_sandbox_denied`. Chrome stderr'de sabit `sandbox initialization failed: Operation not permitted` tanısı ayrıştırıldı. Bu dış sandbox ile Chrome sandbox başlangıç çakışmasıdır; repo deny kuralına özgü değil. Tam GUI temiz/repo erişimsiz ortam kabulü **HAYIR**. Chrome güvenliği düşürülmedi; sandbox aşılmadı.
- Sonraki dar adım: native giriş aracı erişilebilirken düzeltilmiş hedefin paketli raporunu tamamlamak; aralıklı native Chrome başlangıç hatasını yeni audit ile yakalamak; repo olmayan temiz ortamda ayrıca kabul. Önceki başarısız kayıtlar korunmalı. Kullanıcı DB/control/emergency ve Burp'a dokunulmadı; IP/Viewer yolu değiştirilmedi. GitGuardian resmî olay eşleşmesi/kapanışı **açık/doğrulanmamış**, yeni OAuth yok.

---

# Nova devir notu — 2026-10-02

## Kaynakta açık yollarla sınırlı yerel Browser araştırması (bu tur)

- `b425605` temiz `main` üzerinden, kaynakta EXPLICIT kapsam içi olarak belirtilen **aynı loopback kökenindeki en çok üç URL** için salt okunur GET planı eklendi. Hedef sayfadan keşfedilen bağlantılar otomatik istek üretmiyor (`max_depth=0`). Her gözlem mevcut Browser wire guard, Gates 0–6, onay/politika sürümü, bütçe ve STOP/EMERGENCY denetiminden geçiyor. Özel kaynak yolu için ayrı yeni deney ve yetkiyle tekrar gözlem var.
- Fixture oracle/bağımsız kayıt kanıtı olmayan farklı yerel hedeflerde iki gözlem 200 olsa bile `CONFIRMED` bulgu üretilmiyor; rapor `BOUNDARY_OBSERVED` veya `INCONCLUSIVE` ve 0 doğrulanmış bulgu gösteriyor. Eski owned laboratuvarın kayıt oracle/receiver kanıtı varsa anonim özel veri açığının `CONFIRMED` yolu korunuyor.
- Gerçek Chrome opt-in: harici owned hedef ve auth-boundary testleri **17 passed**; Browser wire negatif alt kümesi **11 passed**. Harici hedeflerde root, açık kaynak yolu ve bağımsız tekrar görüldü; `/excluded` ve sayfadan çıkan `/unlisted` hedefe ulaşmadı. Bu ölçümler doğrudan gerçek Chrome/izole HTTP testidir, paketli GUI değildir. Önceki normal paketli GUI kopyasında sohbetten owned laboratuvar için 4 gözlem/1 doğrulanmış bulgu; farklı yapılı düzeltilmiş hedef için 4 gözlem/0 bulgu ve aynı sohbet raporu görüldü; kapat/aç sonrası raporlar izole SQLite'dan döndü. Bu GUI kanıtı son `max_depth=0` değişikliğinden **önceki** pakettedir.
- Son kaynakla gömülü motorlu `Nova.app` yeniden derlendi. Repo okumasını reddeden `sandbox-exec` altında **tam GUI sohbetten rapora kabul başarısız**: Browser CDP `Page.enable` aşamasında `ConnectionError`, 0 gözlem. Aynı hata repo kısıtı olmayan `sandbox-exec` tanı kopyasında da oluştu, sandbox dışında CDP hazırdı. Bu nedenle repo/.venv erişimi olmayan GUI kabulüne **HAYIR**; motor health sonucu bunun yerine geçmez. İlk `ChromeStartupError` ve bu başarısız izole kayıtlar silinmedi.
- Son değişikliklerden sonra tam çevrimdışı regresyon **3131 passed / 0 failed / 85 skipped** (329 saniye). Kullanıcı isteğiyle burada duruluyor; son paket üzerinde yeniden GUI kabul yapılmadı. Kullanıcı DB/control/emergency, Burp ve dış hedefler korunur. GitGuardian olayının resmî eşleşmesi/kapanışı hâlâ doğrulanmadı.

### Sonraki adım

`sandbox-exec` altında CDP `Page.enable` bağlantı kopmasının nedenini izole şekilde çöz; ardından **son** paket kopyasında repo erişimi reddedilerek iki sohbet senaryosu, hedef sayaçları ve kapat/aç geçmişi kabulünü tekrar çalıştır. Dış programa aktif trafik göndermeden gerçek hedeflerde özel veri/anonimlik/etki için güvenilir oracle ve kaynak edinimi sınırlarını genişlet.

## `c451cc0` sonrası paketli GUI ve gömülü motor kabulü

- Başlangıç `c451cc0`, temiz `main`. Native GUI otomasyonu ile **son derlenmiş** `NovaAcceptance.app` izole `/private/var/.../nova-acceptance-a5syxaki` profilinde açıldı. Sohbette sahip olunan `127.0.0.1` program bağlantısı, üç kaynak belgesi/kural satırları ve kapsam kartı göründü; operatör formuna kaynaktan zaten EXPLICIT olarak doğrulanmış hedef yazıldı, yeni politika hash'i ve açık onay düğmesi çıktı. Onaydan sonra gerçek Chrome/CDP hedefe bir `GET /` gönderdi; aynı sohbet raporu 1 HTTP 200 gözlem, 0 doğrulanmış bulgu gösterdi. Sayaç bu son kabulde 1→2 (önceki ayrı kabul denemesi de bir `GET /` yapmıştı); `/excluded` 0. Bu, henüz kaynakta yapısal olarak bulunmayan bir varlığın operatörce yetkilendirilmesi kanıtı değildir: böyle girişler taslak kalır.
- Aynı paketli GUI'de kaynakça kapsam dışı sayılan `/excluded` varlığını dahil etme girişimi öneriyi yürütülemez yaptı; hedef sayacı 2→2. Kaynak belgesi tekliften sonra v1→v2 değiştirildiğinde onay `Program source changed or is unavailable` ile reddedildi; sayaç 2→2. Uygulama tamamen kapatılıp aynı izole DB/control ile açıldı; proje, sohbet, 1 gözlemli rapor geri geldi, eski onay ve operatör formu devre dışıydı, sayaç 2→2. Eski önerinin ham ID'si kalıcı sohbet JSON'una yazılmıyor. Ek **gerçek HTTP/API** kontrolünde ayrı izole DB'de ilk backend sürecinin verdiği tam öneri ID'si ikinci backend sürecine tekrar gönderildi: HTTP 400, owned hedefe 0 istek. Bu son kontrol paketli GUI değil.
- İlk paketli deneme `ChromeStartupError/cdp_timeout` ve 0 hedef isteğiyle FAILED olarak izole DB'de korundu. Tanı kopyasında Chrome DevTools portunun açıldığı görüldü. CDP'nin `127.0.0.1` sağlık/list sorguları artık sistem proxy yorumunu devre dışı bırakan yerel opener kullanıyor; sonraki ve son paketli kabulde gerçek Chrome isteği/rapor başarılı. Aynı kaynak sürümünde ikinci öneride görülen politika hash çakışması, her host Browser önerisine ayrı politika sürümü verilerek giderildi. Operatör scope endpoint'i store/conversation/state/TTL bağını denetliyor; resmî dışlama iddiası öneriyi kapatıyor.
- `.app` içinde PyInstaller onedir Python motoru ve `bugbounty_ai` bulunuyor; Tauri yalnız `Contents/Resources/nova-engine/nova-engine` başlatıyor, repo/.venv fallback yok. Repo dışındaki **aynı son kabul kopyasının motoru**, repo okuması macOS sandbox ile reddedilmiş ortamda health 200 ve yeni izole DB oluşturdu. Native GUI akışı repo dışındaki kopyada çalıştı; ancak **GUI sürecinin kendisi repo-okuması reddedilmiş sandbox içinde** sürülmedi. Temiz makinede tüm GUI akışı bu nedenle henüz kanıtlanmadı; `.dmg` tek başına kanıt sayılmıyor.
- Son paketli kabul: gerçek macOS Chrome/owned loopback; Kali/Burp, mock veya dış bug bounty hedefi kullanılmadı. İlgili opt-in Browser/kapsam/program testleri 31 passed (karma gerçek Chrome + yerel fikstür). Çevrimdışı suite 3130 passed / 83 skipped / 1 failed: tek hata, repo Python modülünü zorunlu tutan bayat `test_desktop_shell_mvp_6` statik beklentisiydi; test gömülü motor invariant'ına uyarlandı ve ilgili dosya 21/21 geçti. Tam suite bu yalnız test düzeltmesinden sonra yeniden koşulmadı. Kullanıcı DB/control/emergency, Burp ve kullanıcı pencereleri korunur. GitGuardian olayının resmî dosya/satır eşleşmesi ve kapanışı hâlâ doğrulanmadı.

### Sıradaki gerçek engel

Repo erişimi açıkça reddedilmiş ayrı ortamda **paketli GUI'nin tamamını** açıp aynı sohbet akışını sürmek; ayrıca gerçekten eksik/çelişkili scope için güvenli operatör tamamlama sözleşmesini belirlemek. Kaynakta açıkça bulunmayan varlık onaylanmamalı.

## `d17d178` sonrası — operatör-scope sohbet akışı UI'a bağlandı (2026-10-01)

### Bizzat ne çalıştı (doğrulandı)
- **Dikey akış tamam (Rust→TS→UI):** `POST /api/task/operator-scope` artık uçtan uca bağlı: yeni Rust komutu `task::task_operator_scope` (default-deny allowlist'e eklendi) → `tauri_bridge.taskOperatorScope` → `engine.operatorScope` → `ui/views.scopeCompletion` formu → `app.onOperatorScope`. TypeScript `tsc` ve `cargo check` temiz; release `Nova.app` + `Nova_0.1.0_aarch64.dmg` **derlendi**.
- **Kaynaklı kapsam kartı (görsel doğrulandı):** Derlenmiş UI'ı gerçek tarayıcıda (http) crafted state ile render ettim; kart dört kovayı ayırıyor: **Kaynakla doğrulanan (kapsam içinde)** / **Operatör taslağı — yetki değil** / **Belirsiz — yürütülemez** / **Kapsam dışı**, her satırda kaynak_id + locator, ayrıca kaynak URL/edinme tarihi/SHA256 (sourceReview) ve **politika sürümü (hash)**. Operatör formu (varlık girişi + dahil/hariç + "Kapsama ekle ve yeniden incele") tıklanınca `onOperatorScope(proposal_id, [{value,in_scope}])` callback'i **tetiklendi** (konsolda doğrulandı). Not metni: "Yazdığınız varlık tek başına yetki değildir; yalnız resmî kaynağın yapısal kapsamıyla doğrulanırsa kapsam olur. Güncelleme sonrası önceki onay geçersizdir." `app.onOperatorScope` kart güncellenince `proposalActionable=false` yapıyor (eski onay geçersiz, yeniden onay şart).
- **Güvenlik:** operatör girdisi yalnız kaynağın YAPISAL in-scope okumasıyla eşleşirse EXPLICIT olur (geçen tur düzeltildi; salt-metin eşleşmesi terfi ettirmez); kaynak dışladıysa reddedilir; belirsiz/bulunamayan OPERATOR_DRAFT/AMBIGUOUS kalır → compiler yalnız EXPLICIT in-scope'u map eder. Endpoint ağ yapmaz, hedefe 0 istek gönderir. Amendment policy_hash'i değiştirir (STALE).

### Bizzat YAPILMAYAN (dürüst)
- **Paketli NovaAcceptance.app GUI kabulü GERÇEKLEŞTİRİLMEDİ.** Native Tauri penceresini bu oturumdan sürücüleyemiyorum (tarayıcı araçları web sayfası sürer, native pencereyi değil). UI kodu gerçek tarayıcıda çalıştı ve backend endpoint e2e test edildi; ancak bağlantı→kart→tamamlama→onay→Browser gözlemi→rapor→kapat/aç tam GUI akışını paketli uygulamada BİZZAT çalıştırmadım. "Tamamlandı" demiyorum.

### Taşınabilir paket gerçekten hazır mı? — HAYIR
- `Nova.app` + `.dmg` derleniyor; önceki DMG hatası geçici bir **stale "Nova" volume / Finder AppleScript** flake'iymiş (bu sefer temiz volume ile sorunsuz derlendi) — kod sorunu değil.
- Ancak **taşınabilir değil:** `backend.rs` motoru derlendiği REPO'dan başlatıyor (`repo_root()`) ve Python'u `<repo>/.venv/bin/python3`'ten (sistem Python 3.13 symlink) çözüyor. Temiz makinede repo/.venv yoksa uygulama "a packaged Python runtime is not included yet" hatası verir. Bu turda gömülü relocatable Python denemedim (çok adımlı, temiz ortamda doğrulanamaz); taşınabilir olduğunu iddia etmiyorum. Gereken: relocatable Python (python-build-standalone/py2app) + `bugbounty_ai` paketini bundle Resources'a koyup `backend.rs`'i oraya yöneltmek, sonra temiz makinede başlatmayı doğrulamak.

### Doğrulama ve güvenlik
- Desktop statik invariant testleri (Rust komut seti, TS token/storage taramaları, UI sözleşmeleri) 217 passed; operatör-scope birim 8/8 + endpoint e2e 2/2. Tam çevrimdışı suite: 3131 passed, 83 skipped, 0 failed. Aralıklı STOP düzeltmesi (`254c600`) korunuyor (0 başarısız). Dış hedefe aktif trafik yok; kullanıcı DB/control/emergency, Burp süreci, pencereler korundu. GitGuardian olayı hâlâ açık/doğrulanmamış; diff secret-tarandı.

### Tek sonraki ürün adımı
Paketli `NovaAcceptance.app` izole profilinde bağlantı→kapsam tamamlama→kaynaklı kart→onay→gerçek Browser gözlemi→rapor→kapat/aç akışını GUI otomasyonuyla bizzat çalıştırıp hedef istek sayaçlarını (kapsam dışı/kaynak değişimi → 0) ölçmek; ardından gömülü Python runtime ile taşınabilir paketi temiz ortamda doğrulamak.


## `0a03022` sonrası — operatör-taslak güvenlik düzeltmesi + sohbet API bağlama (2026-10-01)

### Öncelik 1 — operatör-taslak gerçekten kullanılabilir (güvenli)
- **Güvenlik düzeltmesi (kritik):** Önceki `reconcile_with_source` bir operatör girdisini kaynak metninde SALT substring eşleşmesiyle `EXPLICIT`'e terfi ettiriyordu — bir alan adının belgede geçmesi in-scope kanıtı değildir. Artık korroborasyon kaynağın YAPISAL okumasına karşı yapılıyor: operatör girdisi yalnız deterministik extractor'ın resmî belgeden BAĞIMSIZ olarak türettiği, AYNI normalized_value + AYNI üyelikteki EXPLICIT varlıkla eşleşirse `EXPLICIT`'e terfi eder (yani kaynağın kendi in/out-of-scope grameri/tablosu altında geçtiyse). Kaynak onu OUT-of-scope listeliyorsa operatörün in-scope iddiası reddedilir (dışlama kazanır); kaynak belirsiz/çelişkili ya da hiç listelemiyorsa `OPERATOR_DRAFT`/`AMBIGUOUS` kalır — hiçbiri aktif kapsam olmaz (compiler yalnız EXPLICIT in-scope'u map eder). Yeni API: `source_asset_index` + `reconcile_against_index` (kaynağın önceden ayrıştırılmış varlıklarına karşı, yeniden fetch yok).
- **Sohbet API bağlama (yeni, test edildi):** `POST /api/task/operator-scope` (+ `TaskService.operator_scope`). Aynı konuşmada operatör eksik kapsamı tamamlar; endpoint girdileri proposal'ın MEVCUT `candidate_policy.candidate_assets`'ine (kaynak-türevli) karşı reconcile eder, birleştirir, ConflictAnalyzer'dan geçirir, registry'deki candidate'ı günceller (sonraki execute onu kullanır) ve farklılaştırılmış kart döndürür: `auto_verified / operator_draft / ambiguous / excluded` + `policy_hash` + `conflicts`/`ambiguities`. **Ağ yok, hedefe 0 istek.** Amendment `parser_version`'a `+operator` ekler → `policy_hash` değişir → önceki onay geçersiz (STALE).
- **Durum ayrımı:** taslak (operatör iddiası) / kaynak-doğrulaması (EXPLICIT, kaynak provenance'ı) / insan onayı (compile) ayrı; `OPERATOR_DRAFT` asla "resmî kaynaktan doğrulandı" diye sunulmaz (`source_id="operator:<id>"`, confidence=0.0). Gates 0–6, yöntem/hız/bütçe/STOP/EMERGENCY değişmedi.
- **Yeni genel parser YAZILMADI.** Gerçek SPA/platform sayfası güvenilir okunamadığında eksik resmî kapsam kullanıcıdan operatör-taslak yoluyla istenir; belirsizlik "çözülmüş" sayılmaz.

### Öncelik 2 — paketli NovaAcceptance tam akış
- **Yapılmadı (dürüst):** uçtan uca paketli GUI kabulü (bağlantı→kart→operatör tamamlama→onay→Browser/Kali/Burp→rapor→kapat/aç geçmiş) bu turda GERÇEKLEŞTİRİLMEDİ; frontend (TS/UI) kart render'ı ve GUI sürücüsü bağlanmadı. Endpoint yapısal `scope_card` döndürüyor; UI render'ı + paketli görsel kabul bir sonraki adım. Yarım işi "tamam" diye sunmuyorum.

### Öncelik 3 — teslim edilebilirlik (paketleme) — somut engel
- `.app` motoru derlendiği REPO'dan başlatıyor: `backend.rs` Python'u `NOVA_PYTHON` → `<repo>/.venv/bin/python3` → sistem `python3` sırasıyla çözüyor; `root = repo_root()` bulunamazsa uygulama "a packaged Python runtime is not included yet" hatası veriyor. `.venv/bin/python3` sistem Python 3.13'e symlink (taşınabilir değil). Dolayısıyla başka makinede çalışmaz: **taşınabilir Python runtime paketlenmemiş**. DMG hedefi tanımlı ama bu hostta `bundle_dmg.sh` (Finder/AppleScript) geçici olarak başarısız oldu — ayrı bir ortam sorunu. Taşınabilir paket/DMG bu turda ÜRETİLMEDİ ve temiz ortamda doğrulanMADI; paketlenmiş gibi sunmuyorum. Gereken: gömülü relocatable Python (python-build-standalone/py2app) + `bugbounty_ai` paketini bundle resource olarak taşımak.

### Doğrulama ve güvenlik
- Hedefli: operatör-taslak birim 8/8 (salt-text terfi artık YOK, kaynak-dışlama reddi, yalnız yapısal in-scope terfi); operatör-scope endpoint e2e 2/2 (kart ayrımı + hedefe 0 istek + bilinmeyen proposal reddi). Task/program regresyonu 116 passed, 5 skipped. Tam çevrimdışı suite: 3131 passed, 83 skipped, 0 failed. Aralıklı STOP düzeltmesi (`254c600`) korunuyor (bu suite'te 0 başarısız).
- Dış hedefe aktif trafik yok. Kullanıcı DB/control/emergency, Burp süreci, pencereler korundu. GitGuardian olayı hâlâ açık/doğrulanmamış; diff secret-tarandı, yeni gizli değer yok.

### Tek sonraki ürün adımı
Frontend'de `scope_card`'ı (auto_verified/operator_draft/ambiguous/excluded + kaynak linkleri/hash/tarih) render edip operatör tamamlama formunu `/api/task/operator-scope`'a bağlamak; ardından izole `NovaAcceptance.app`'te bağlantı→kart→tamamlama→onay→rapor akışını görsel doğrulamak.


## `776758d` sonrası — STOP yarışı kök neden + operatör-taslak kapsam akışı (2026-10-01)

### STOP yarışı (çözüldü, kanıtlı)
- **Kök neden (tahmin değil, yakalandı):** `stop` (veya PAUSE/EMERGENCY) araştırma döngüsünün `_halted()` sınır kontrolleri ARASINDA, bir iterasyon sürerken operasyonel state'i RUNNING'den çıkarınca, döngünün bir sonraki `ResearchSession.advance()` çağrısı `OperationalStateError` fırlatıyordu; `_run` bunu çökme sayıp `machine.fail()` ile session'ı **FAILED** yapıyordu (gözlenen: substate HYPOTHESIZING, executed=0), `stop()` ile yarışarak. Enstrümante edilmiş koşuda birebir görüldü: `stop` 200 döndü ama snapshot FAILED.
- **Üretim düzeltmesi:** `ResearchLoop._advance` artık eşzamanlı operasyonel durdurmayı graceful halt sayıyor — `OperationalStateError`'ı yutup bir sonraki `_halted()` kontrolünün döngüyü doğru stop sebebiyle temiz bitirmesine izin veriyor. Yürütme etkilenmez: runner'ın emergency/operational kapısı session RUNNING değilken her dispatch'i bağımsız bloklar. Sabit sleep BÜYÜTÜLMEDİ; assertion gevşetilmedi.
- **Test senkronizasyonu:** tek-worker launcher'da önceki testin döngüsü slot'u tutabildiği için `start` meşru 409 WORKER_BUSY dönebiliyor; test artık (koşul-temelli) slot boşalıp session RUNNING'e ulaşana kadar bekliyor, sonra STOPPED/STOPPING için yokluyor.
- **Tekrar sonucu:** modül 25/25 temiz (önce ~%6 flaky); doğrudan start→anında-stop stresi 40/40 STOPPED, 0 FAILED; loop/worker regresyonu (24/25/26/54/mvp_4/27/15) 165 passed. Commit `254c600`.

### Operatör-destekli kapsam taslağı (yeni, backend)
- **Gerçek kaynak durumu (salt-okunur, aktif hedef trafiği YOK):** erişilebilen gerçek programların hiçbiri doğrulanabilir YAPILANDIRILMIŞ resmî kapsam kaynağı sunmuyor — github/hackerone JS-SPA (0 varlık), gitlab prose (0), mozilla prose (0); bounty.github.com nav metnini OTHER/UNSUPPORTED olarak aşırı-yakaladı (yetki vermez). Dolayısıyla görevin 4. adımı gereği YENİ spekülatif parser EKLENMEDİ; bunun yerine operatör-taslak akışı eklendi.
- `rules_model.CandidateStatus.OPERATOR_DRAFT` + `scope/operator_draft.py`: operatörün girdiği varlıklar `OPERATOR_DRAFT` + `source_id="operator:<id>"` ile etiketlenir (asla "resmî API'den doğrulandı" diye sunulmaz), tek başına HİÇBİR şeye yetki vermez (compiler yalnız EXPLICIT in-scope varlıkları aktif ScopeRule'a map eder). `reconcile_with_source` her taslağı edinilmiş kaynak metniyle satır-satır karşılaştırır: kaynak belgesinde gerçekten geçen varlık, o belgenin provenance'ıyla (URL + line locator + bounded alıntı) EXPLICIT'e terfi eder; geçmeyen taslak OPERATOR_DRAFT kalır ve dışlanır. Böylece operatör varlığı ancak HEM kaynakla doğrulanıp HEM insan onayından (policy_hash'e bağlı) geçerse aktif kapsam olur. `classify_for_card` kartı auto_verified / operator_draft / ambiguous / excluded olarak ayırır. Terfi policy_hash'i değiştirir → önceki onay taşınamaz (STALE).
- **Testler:** `test_operator_scope_draft_74.py` (6): draft etiketi/operatör source_id, draft tek başına ALLOWED vermez, yalnız korroborasyonlu terfi, terfi+onay sonrası ALLOWED ama korroborasyonsuz kardeş değil, kart ayrımı, terfi→hash değişimi→eski onay reddedilir. `test_program_rules_33` 54/54 (yeni enum güvenli).
- **Sınır / yapılmayan:** operatör-taslak akışı bu turda BACKEND (model + reconcile + card projeksiyonu); canlı sohbet/NovaAcceptance UI kartına henüz bağlanmadı → bu yüzden görsel kabul gerekmedi. Bağlama sonraki adım.

### Doğrulama ve güvenlik
- Tam çevrimdışı suite: 3127 passed, 83 skipped, 0 failed (önceki turdaki aralıklı başarısızlık artık yok — deterministik). Gates 0–6, tek-kullanım send authority, STOP/EMERGENCY, bütçe, Browser/Kali/Burp, IP/Viewer korundu. Dış hedefe aktif trafik yok; yalnız kamuya açık politika sayfaları GET edildi. Kullanıcı DB/control/emergency, Burp süreci, pencereler korundu. GitGuardian olayı hâlâ açık/doğrulanmamış; commit öncesi diff secret-tarandı, yeni gizli değer yok.


## `9ef9320` sonrası — yapılandırılmış HTML tablo kapsamı onboarding (2026-10-01)

- Seçilen gerçek biçim: **server-rendered HTML `<table>` kapsam tablosu** (self-hosted/statik program sayfalarında in/out-of-scope varlıkların en yaygın yapılandırılmış sunumu). Gerekçe: deterministik ayrıştırılabilir, mevcut SSRF/bundle/provenance/ScopeGuard/lifecycle makinesine takılıyor, LLM gerektirmiyor. `rules_extractor.py`'ye izole, additive `_ScopeTableParser` eklendi; `extract()` yalnız `<table>` varsa çalıştırır; satır-grameri yolu değişmedi. PARSER_VERSION 1.0.0→1.1.0.
- **Nasıl çalışıyor (deterministik, fail-closed):** tablo yalnız (a) tanınabilir ASSET sütunu VE (b) net in/out sinyali varsa çıkarılır — sinyal: başlık/caption `In scope`/`Out of scope` grameri, VEYA hücre değerleri (`In scope`/`Out of scope`/`yes`/`no`/`eligible`/`excluded`/`✓`/`✗`) ile belirlenen üyelik sütunu. Satırlar MEVCUT `ScopeNormalizer`'dan geçer → wildcard/CIDR/URL-prefix/apex ayrımı ve punycode/port korunur. Provenance `source_location=table:T:row:R`, kaynak hash + fetch zamanı. Aynı varlık hem in hem out → ConflictAnalyzer CONFLICTED, dışlama kazanır (compile reddedilir). Tanımlanamayan/etiketsiz tablo → hiçbir şey çıkarmaz, `ambiguities`'e yazar, lifecycle VALIDATED'e düşmez (DRAFT) → onay kartında aktif araştırma seçeneği açılmaz.
- **Dedup güvenliği:** tablo+satır birleşiminde dedup anahtarı `(normalized_value, in_scope)` — aynı değerin in VE out kaydı korunur ki dışlama-önceliği çakışması kaybolmasın (bir regresyonu bu sırada yakalayıp düzelttim).
- **Cross-origin / redirect / erişilemez / değişen / STALE:** değiştirilmedi; `acquire_bundle` yalnız AYNI origin (root + doğrudan bağlı kural sayfaları), farklı origin / başka origine redirect / erişilemez → fail-closed; onay sonrası kaynak/kapsam değişimi → `STALE`, sonraki gönderim reddedilir. (test_linked_program_sources_48 + test_program_rules_33 bunları zaten kanıtlıyor; bu turda tablo biçimiyle uçtan uca tekrar doğrulandı.)
- **Testler (bizzat koşuldu):** `test_program_scope_extraction_limits_72.py` yeniden yazıldı (6 test: membership-column / heading-hint tablo çıkarımı, in-out CONFLICTED+exclusion-wins, etiketsiz tablo→ambiguous, yapılandırılmamış prose→0 varlık fail-closed, safe-harbor benign). Yeni `test_structured_scope_onboarding_73.py` (2 test): tablo biçimi gerçek üretim pipeline'ında (acquire→bundle→extract→proposal/card) provenance ile onboard oluyor VE kaynak incelemesi hedefe **0 aktif istek** gönderiyor; etiketsiz tablo CLARIFICATION_REQUIRED, 0 hedef isteği. Hedefli rules regresyonu (33+48+3a+41) 86 passed, 4 skipped. Tam çevrimdışı suite: 3120 passed, 83 skipped + 1 ön-mevcut aralıklı timing flaky (`test_desktop_integration_mvp_8::test_stop_moves_a_session_out_of_running`, session yaşam döngüsü; bu diff ona dokunmuyor, izole 5/6 geçti).
- **Gerçek kamuya açık belge edinimi (salt-okunur, aktif hedef trafiği YOK, 2026-10-01):** 4 program/politika sayfası GET edildi. `bounty.github.com` SUCCESS ama JS-SPA kabuğu (tablo yok) → 27 "varlık" nav metninden, hepsi OTHER/**UNSUPPORTED** (gerçek domain değil, yetki vermez; satır-gramerinin bilinen aşırı-yakalaması, tablo koduyla ilgisiz). `about.gitlab.com/security` SUCCESS 0 varlık. `hackerone.com/security` SUCCESS JS-SPA 0 varlık. mozilla client-bounty 404 SOURCE_UNAVAILABLE. **Dürüst sonuç:** tablo-onboarding yolu gerçek ve tablo biçiminde doğrulandı, ama erişilebilen gerçek programların hiçbiri kapsamı statik server-rendered tablo olarak sunmuyor (SPA/prose) → canlı gerçek kapsam hâlâ güvenilir çıkarılamıyor, ve bu fail-closed (0 EXPLICIT varlık → ScopeGuard yetki vermez). Yarım/çıkarılamayan kapsam tam yetki gibi sunulmadı.
- **Korunanlar:** Gates 0–6, tek-kullanım send authority, STOP/EMERGENCY, bütçe, Browser/Kali/Burp, IP/Viewer. UI/sohbet akışı değişmedi (yalnız backend extractor) → paketli görsel kabul tekrarı gerekmedi. Kullanıcı DB/control/emergency, Burp süreci, kullanıcı pencerelerine dokunulmadı. GitGuardian olayı hâlâ açık/doğrulanmamış.
- **İlk sınırlı dış hedef testine geçmeden hâlâ gereken:** (a) SPA/dinamik platform scope'u için güvenli yapılandırılmış edinim (platform API veya onaylı manuel scope girişi) + resmî-ilişki kanıtı; (b) satır-grameri aşırı-yakalamasını daraltma (nav metni "scope" başlığını tetiklememeli); (c) auth/rol/oturum ve etki semantiği modeli (şu an auth koşulu yalnız UNSUPPORTED); (d) rate/metot kurallarını uygulanabilir kısıt olarak bağlama; (e) operatörün onay kartında kapsamı+kaynağı doğrulayıp açıkça onaylaması (insan onayı policy_hash'e bağlı, zaten zorunlu) ve taşınabilir runtime/DMG.


## `89ed582` sonrası — program kuralı onboarding'in gerçek destek denetimi (2026-10-01)

- Bu tur kod yeniden yazılmadı; mevcut `rules_acquisition`/`rules_extractor`/`rules_model`/`rules_compiler`/`rules_bundle`/`program`/`guard` yolları dosya-fonksiyon düzeyinde denetlendi ve hedefli testler bizzat koşuldu (iddia tekrarı değil). Tek eklenen: `tests/test_program_scope_extraction_limits_72.py` (3 test) — gerçek sayfa davranışını çevrimdışı sabitler.
- **Bugün güvenilir olan (deterministik, fail-closed, LLM'siz):** SSRF guard (şema/kimlik/özel-IP/metadata/port/DNS-rebind connect-time); otomatik-redirect yok, her hop doğrulanır; boyut/süre/redirect sınırları; içerik hash'i + fetch zamanı; 401/403→AUTHENTICATION_REQUIRED, 404/5xx→SOURCE_UNAVAILABLE. Varlık türleri: DOMAIN/WILDCARD_DOMAIN(`subdomains_only` + belirsiz varyant)/URL_PREFIX/IP/CIDR; punycode/port normalizasyonu; apex≠wildcard; segment-sınırı bypass koruması; IPv6 bracket. Bölüm başlıklarıyla in/out-of-scope; prohibited kategoriler EXPLICIT: data_modification/DoS/automated_scanning/social_engineering/physical. Safe-harbor tespiti. Alan-düzeyi provenance (source_id, source_location=line:N, bounded≤256 alıntı, content_hash). ConflictAnalyzer: dışlama daima dahil etmeyi ezer (CONFLICTED), çelişkili kural ve belirsiz varlık işaretlenir; lifecycle DRAFT/VALIDATED/CONFLICTED. İnsan onayı `policy_hash`'e bağlanır; `compile_active_policy` yalnız VALIDATED/AWAITING onaylı adayı ACTIVE yapar, scope-narrowing alt küme zorunlu, genişletme reddedilir; kaynak değişimi hash'i değiştirir→eski onay geçersiz (STALE, Gate-2 bloklar). Çok-belge bundle yalnız AYNI origin (root + doğrudan bağlı kural sayfaları), farklı origin / başka origine redirect / erişilemez / okunamaz → fail-closed; revision hash ile değişiklik tespiti.
- **Bilinçli fail-closed sınırlar (izinli'ye DÖNMEZ):** rate/hız limiti → UNSUPPORTED (Gate-4 bütçesi ayrı, temporal limit reddedilir); HTTP metot kuralları → UNSUPPORTED; tanınmayan koşul/prose ("only/except/unless/must/may/forbidden") → uninterpreted_condition UNSUPPORTED; mobile/OTHER varlık → UNSUPPORTED.
- **Gerçek gaps (gerçek programa geçişin önündeki somut engeller):**
  1. **Yapılandırılmış scope okunamıyor.** Canlı salt-okunur denetim (2026-10-01): `https://www.mozilla.org/en-US/security/bug-bounty/` → fetch SUCCESS (41KB, hash kaydedildi, safe_harbor=True, 13 engagement kuralı) ama **0 scope varlığı** — scope tablo/prose içinde, satır-grameri tanımıyor → hiçbir hedef in-scope olmadı (fail-closed, hallüsinasyon yok). `https://bughunters.google.com/about/rules/` → 404 SOURCE_UNAVAILABLE (ayrıca JS SPA), dürüstçe eksik raporlandı, etrafından dolaşılmadı. Bu `test_program_scope_extraction_limits_72.py` ile çevrimdışı sabitlendi (tablo/prose → 0 in-scope → ScopeGuard ALLOWED vermez; açık gramer → çıkarılır, pozitif kontrol).
  2. **Farklı-origin resmî platform scope linkleri desteklenmiyor** — `acquire_bundle` cross-origin'i fail-close ediyor (manuel doğrulama). Gerçek platformlarda (program sayfası ↔ vendor scope dokümanı farklı origin) bu sık; güvenilir resmî-ilişki doğrulaması olmadan açılmamalı.
  3. **Kimlik doğrulama koşulu için ayrı model yok** — "authentication required" yalnız koşul-kelimesi içeriyorsa UNSUPPORTED'a düşer; aksi halde sessizce atlanabilir (yine de yetki vermez). Onay kartında açık bir "authenticated testing gerekli" sinyali yok.
  4. **Dinamik/JS-render scope listeleri** (HackerOne/Bugcrowd yapılandırılmış scope tabloları) statik HTML fetch ile gelmiyor.
- **Değişmeyenler korundu:** Gates 0–6, tek-kullanım send authority, STOP/EMERGENCY, bütçe, Browser/Kali/Burp, IP/Viewer. Bu turda dış hedefe aktif istek YOK; yalnız iki resmî POLİTİKA sayfası salt-okunur GET edildi (hedef trafiği değil). Kullanıcı DB/control/emergency ve Burp sürecine dokunulmadı. UI/yürütme yolu değişmedi → paketli görsel kabul tekrarına gerek yok.
- **Ölçülen testler (bizzat koşuldu):** test_program_rules_33 + test_linked_program_sources_48 = 56 passed, 3 skipped (canlı kali/burp wire). Hedefli scope/program regresyonu (33+48+3a+41+72) = 89 passed, 4 skipped. Yeni 72 = 3 passed. Tam çevrimdışı suite: 3116 passed, 83 skipped, 0 failed (çevrimdışı; önceki turdaki 53 canlı-altyapı başarısızlığı 63921af+89ed582 ile opt-in env gate'lerine alınmış). Gerçek resmî belge edinimi: 1 SUCCESS (Mozilla, 0 scope varlığı), 1 SOURCE_UNAVAILABLE (Google 404). Owned fixture / gerçek Chrome / mock / paketli sohbet bu turda yeniden üretilmedi (kaynak-denetim turu).
- **İlk sınırlı dış aktif kabul için hâlâ eksik somut şartlar:** (a) gerçek programın scope'unu güvenilir yapıya çeviren edinim (yapılandırılmış tablo/platform API veya onaylı manuel giriş) + resmî-ilişki doğrulaması; (b) cross-origin kural dokümanı için güvenli kaynak-doğrulama; (c) auth/rol/oturum ve etki semantiğinin modeli; (d) rate/metot kurallarını yalnız UNSUPPORTED değil uygulanabilir kısıt olarak bağlama; (e) taşınabilir Python runtime + DMG paketleme (ayrı açık engeller). GitGuardian olayı hâlâ açık/doğrulanmamış.


## `63921af` sonrası — paketli ilk deneme ve eski Chrome sınır testi (2026-10-01)

- Başlangıç `63921af`, temiz `main...origin/main`. Önceki izole `nova-acceptance-3vos4t55/nova.db` **salt okunur** incelendi: düzeltilmiş hedefin ilk task'ı hâlâ `FAILED`, ikinci ayrı task `COMPLETED`. İlki `session.start` sonrası 10,416 saniyede `session.failed(loop_error)` oldu; experiment/observation/network decision yok. Eski worker yalnız `RuntimeError` sınıfını sakladığı için özgül exception metni/log mevcut değil. Süre, eski Chrome CDP hazır olma sınırı olan 10 saniyeyle güçlü biçimde eşleşiyor; gerçek Chrome çıkışı, port yarışı veya yük kaynaklı gecikme eski kayıttan kesin ayrıştırılamıyor. Bu nedenle eski olayın **tam tetikleyicisi açık**; başarısız kayıt silinmedi veya ikinci başarının arkasına saklanmadı.
- Browser bridge artık portu önceden ayırıp bırakmıyor; Chrome `--remote-debugging-port=0` ile kendisi seçip owned profilde `DevToolsActivePort` yayımlıyor. Canlı süreç/endpoint 20 saniyelik bounded başlangıçta doğrulanıyor; erken çıkış ve CDP timeout ayrı, gizli veri içermeyen `ChromeStartupError` nedeni olarak audit'e yazılıyor. Ağ isteği başlamadan hata fail-closed kalır. İzole gerçek Chrome üretim/rapor matrisi **12 passed**; erken Chrome çıkışı unit testi geçti. Yeni derlenmiş `NovaAcceptance.app` izole `nova-acceptance-sdh_zq_4` profilinde düzeltilmiş owned hedefin **ilk** onaylı sohbet görevi `COMPLETED`: SQLite'da 1 task, 4 observation, 8 network send decision, iki `/protected` HTTP 403 ve 0 confirmed bulgu. Bu tek kabul, aralıklı hatanın her koşulda yok olduğunu kanıtlamaz. Kabul uygulaması kapatıldı; kullanıcı DB/control/emergency/Burp ve pencereleri değiştirilmedi.
- Eski gerçek Chrome opt-in dosyası, gerçek SQLite session/proje politikası, `Actor.HUMAN` onayı, `ExperimentRunner` Gates 0–6 tüketilmiş clearance'ı ve `NetworkRequestGuard` ile uyarlandı. 302 testinde owned sayfa hit=1, kapsam dışı hedef hit=0; karar kaydı izinli kök ve kapsam ret gösterir. Diğer CDP vektörleri gerçek Chrome/localhost hedef sayaçlarıyla test edildi; bir popup kapanışı ana gezinmeyi kesebildiği için test HTTP 200 zorunluluğu yerine **gerçek popup paused/close requested/confirmed ve yasak hit=0** invariantını koruyor. Üç koşuda 22 ayrı test geçti (17 + 1 + 4; tek birleşik koşu sayısı değildir). Çevrimdışı tam Python regresyonu izole `NOVA_DB_PATH`/`NOVA_CONTROL_DIR` ile **3113 passed / 83 skipped**. Skip'ler canlı entegrasyon; mock başarıları gerçek Chrome sayılmadı.
- Tauri release Rust/TypeScript ve `.app` üretimi başarılı, DMG bundler adımında hata (kabul `.app` ile yapıldı). Built macOS binary SHA256 `b101c5d9cca2e7879c935600ed2e4f357387cb58e54e945b417f12fa1c570cd0`; acceptance ad hoc imzası binary hash'ini değiştirir. Python runtime depo kaynağına bağlı olduğundan bu taşınabilir, kendine yeterli dağıtım kanıtı değildir. Yeni migration yok. Eski Kali IP/Viewer ve Burp yolları bu tur yeniden çalıştırılmadı. GitGuardian olayı **açık/doğrulanmamış**; OAuth verilmedi. Sonraki en küçük adım: Chrome startup kategorisi tekrar oluşursa yeni audit nedeni ile gözlemleyip gerçek tetikleyiciyi ayırmak; taşınabilir paket runtime ve DMG sorununu ayrıca çözmek.

## `6a5f13b` sonrası — bayat testler, çevrimdışı regresyon ve paketli kabul

- Başlangıç HEAD `6a5f13b`, `origin/main` ile eşitti; çalışma ağacında **9** commit edilmemiş test dosyası vardı, handoff temizdi. Dosyalar korunup diff incelendi. v17/32 tablo ve açık coordinated Kali registry beklentileri doğrulandı; AST `.execute()` istisnaları yalnız gerçek SQL receiver/dosya çiftlerine daraltıldı. Dokuz dosyanın hedefli koşusu **182 passed**.
- Kalan 66/619b/2/14/8/36 testlerinde güncel ürün yoluna göre beklentiler düzeltildi: `system.network_summary` F3 guest mapper'a eklenmez; chat archive SQLite facade yöntemleri vardır; frontend yalnız eski localStorage anahtarını *siler*; Tauri komutları `lib/task/viewer` modüllerine dağılmıştır; Step 33 fixture'ı production backend gibi worker'ını server'a bağlar. İlk alt küme koşusu **205 passed / 3 failed / 1 skipped**; üç hata ayrıca düzeltildi ve hedefli geçti. Güvenlik deny assertion'ları korunur.
- İlk tam koşu canlı Kali supervisor testlerine opt-in olmadan girip kesildi: **1699 passed / 1 failed / 24 skipped**, tek STOP testi izole tekil koşuda geçti (sıra/yük yarışı, kök neden açık). Sonraki tam koşu **3101 passed / 37 failed / 55 skipped**: eski gerçek Chrome dosyası canlı authority olmadan `Forbidden`, eski local proxy testleri artık zorunlu authority'yi sağlamıyor, eski gerçek Kali/Burp sınıfları listener/VM durumuna bağlı. Browser/Kali/Burp canlı sınıflarına ayrı açık opt-in eklendi; local proxy testleri authority yokken fixture/proxy sayacının **0** kaldığını doğruluyor. Güncel fail-closed Burp alt kümesi **94 passed / 28 skipped**; nihai normal çevrimdışı regresyon **3110 passed / 83 skipped / 0 failed** (tek koşu, izole DB/control). Atlananlar canlı entegrasyon ve önceden koşullu testlerdir; başarı sayılmadı.
- Ayrı gerçek Chrome koşusu: üretim `NetworkRequestGuard` kullanan `test_network_wire_44.py::test_real_chrome_requests_counted_before_wire[allowed]` **1 passed**; önceki Claude 15/15 matrisi bu tur tekrar edilmedi. Eski `test_real_browser_network_boundary.py` opt-in ile tekil 302 denemesinde izinli başlangıç isteği hedefe ulaşmadı (**failed**, 0 hit): dosya yeni canlı authority bağlamına uyarlanmamış; bu test gerçek Browser sınırı için güncel kabul kanıtı değildir. Kalan bakım işi budur. Eski Burp assertion'larının özgül güvenlik niyeti güncel TLS send-authority matrisinde ayrıca sınandı: yanlış policy hash ve bulunmayan clearance için **2 passed**, proxy/hedef hit=0, permit `DENIED/NOT_SENT`; bunlar yerel proxy/fixture testidir, gerçek Kali Burp değil.
- Tauri release `.app` başarıyla derlendi; kabul binary SHA256 `b101c5d9cca2e7879c935600ed2e4f357387cb58e54e945b417f12fa1c570cd0`, kaynak build tabanı `6a5f13b` (bu tur production kodu değişmedi). İki ayrı geçici `NovaAcceptance.app` profili v17 izole DB/control ile paketli sohbet→yerel kaynak/kapsam→onay→gerçek Mac Browser→aynı sohbet rapor akışını gösterdi: kusurlu fixture 4 HTTP 200 gözlem/1 yalnız sentetik hedefe bağlı `CONFIRMED`; düzeltilmiş fixture 2 HTTP 200 + 2 HTTP 403/0 confirmed (`NO_FINDING`). İki rapor da uygulama kapanıp açılınca SQLite'dan geldi, eski onay düğmesi yoktu. Düzeltilmiş profilin ilk denemesi eşzamanlı regresyon sırasında 0 gözlemle `FAILED/RuntimeError` kaldı; otomatik tekrar yapılmadı, yeni görev ayrı onayla başarılı oldu. Kök neden ve paralel yükle Browser kararlılığı açık. Paketli artifact sayısı bağımsız hedef sunucusu sayacı değildir; hedef sayaçları yalnız önceki ayrı Chrome testlerinin kanıtıdır.
- Bu tur canlı Kali IP/Viewer veya gerçek Burp tekrar çalıştırılmadı; paketli kabul Mac Browser'a aittir. Kullanıcı `~/.nova` DB/control/emergency kayıtları, Burp ve pencereleri değiştirilmedi. Gerçek dış programda otomatik `CONFIRMED` yok: güvenilir sahiplik/özel veri oracle'ı, dinamik resmî kural edinimi ve etkilenmiş rol/kimlik kanıtı hâlâ engel. GitGuardian olayı **açık/doğrulanmamış**; resmî kapatma yapılmadı.


## `bec9101` sonrası — bulgu doğrulamasında fixture bağımlılığı ve yanlış sonuçlar

- Eski doğrulama `/protected`, `/public` ve `NOVA_PRIVATE_FIXTURE_...` biçimine bağlıydı. Şimdi özel/açık kaynak yolları kaynak kuralı ve projeye bağlı owned-fixture oracle'ından alınır; yanıt HTML/JSON olabilir. Gerçek program belgesi tek başına gizli veri oracle'ı veya otomatik bulgu yetkisi üretmez. Eski v1 fixture proof kayıtları silinmez, fakat v2 kanıtı olmadan raporda yeniden `CONFIRMED` sayılmaz. Şema değişmedi (v17).
- `CONFIRMED` için ayrı kaynaklı özel kaynak beklentisi ve açık kontrol, doğrudan (redirect olmayan) iki ayrı tamamlanmış anonim GET, hedef tarafı credential içermeyen alıcı makbuzu, kontrol sayfasında bulunmayan owner oracle kaydı, iki bağlı evidence ve geçerli hash zinciri gerekir. Yeniden okunan kaynak/politika ACTIVE kalmalıdır. Etki sınırı yalnız sentetik yerel kayıttır. Farklı yanıt, açık kontrolde aynı kayıt ve redirect `INCONCLUSIVE`; iki doğrudan 403 `NO_FINDING`. STOP/EMERGENCY ve Browser wire guard değiştirilmedi.
- Gerçek Chrome/localhost API: üç Nova fixture sayfa yapısının kusurlu/düzeltilmiş eşleri 3/3 doğru; Nova fixture sınıfı dışında kurulan iki bağımsız sahip olunan yerel uygulamanın rastgele yolları ve HTML/JSON yanıtları 2/2 kusurlu `MACHINE_REPRODUCED`, 2/2 düzeltilmiş `NO_FINDING`; her tam koşuda özel hedef GET=2, açık kontrol=1, kapsam dışı=0, credentialed=0. Açık kontrolde özel kayıt, bağımsız yanıtta değişim ve redirect 3/3 `INCONCLUSIVE`, 0 confirmed; STOP/EMERGENCY ikinci özel GET=0. Bu küçük matris için ölçülen yanlış pozitif=0/5 ve yanlış negatif=0/5; gerçek program genellemesi değildir. Son etkilenen Browser/program paketi 22 passed. v17'ye aykırı kalan `test_evidence_driven_adaptation_27` tablo sayısı testi güncellendi ve dahil edildi; etkilenen birim/mock regresyonu 103 passed, 10 canlı Kali testi seçilmedi. TypeScript kontrolü ve Tauri `.app` build başarılı.
- Son kodla iki ayrı geçici `NovaAcceptance.app` sohbet kabulü: kaynak/plan/onay→gerçek Mac Chrome→aynı sohbette rapor. Kusurlu profilde 4 tamamlanmış deney, 4 HTTP 200 artifact, 1 `CONFIRMED`; düzeltilmişte 2 HTTP 200 + 2 HTTP 403, 0 confirmed; ikisinde kapsam dışı artifact=0. Üçüncü izole denemede ilk Browser deneyi `BrowserExecutionError` yüzünden yanıt üretmedi: `FAILED / INCONCLUSIVE / 0 bulgu`, otomatik tekrar yok. Sonraki iki profil başarılı oldu; tekil hata kök nedeni henüz belirlenmedi. Paketli artifact sayıları hedef sunucu sayacı değildir; doğrudan hedef sayaçları gerçek Chrome API testlerinden gelir. Mock/Burp/Kali bu turun bulgu kanıtı değildir.
- Sınır: Kaynak kuralı ayrıştırıcısı yalnız açık biçimli owned-lab beklentisini tanır; genel bug bounty özel veri niteliği, rol/oturum karşılaştırması ve gerçek kullanıcı etkisi otomatik doğrulanmaz. Genel kullanıcı hedefi için güvenilir owner oracle'ı kurmadan otomatik `CONFIRMED` açılmamalı. Eski IP/Viewer, Kali/Burp, kullanıcı DB/control/emergency ve Burp süreci korunur. Kurulu normal `/Applications/Nova.app` bu turda değiştirilmedi; paket repo Python runtime'ına bağlıdır. GitGuardian olayı açık/doğrulanmamış; OAuth verilmedi. Sonraki engel: BrowserExecutionError'ın güvenli tanısı ve gerçek yerel hedefte kaynak/özel veri beklentisini bağımsız doğrulayan, fixture dışı kanıt sözleşmesi.

- Bağımsız doğrulama (ayrı oturum, kod tabanı otorite): Staged değişiklikler `bec9101` temel alınarak ayrı bir `git worktree` ile karşılaştırıldı. Etkilenen hedefli paket **196 passed / 19 skipped** (skip = `NOVA_TEST_OWNED_BROWSER` opt-in). Kalan paket **2899 passed / 53 failed / 26 skipped**; 53 başarısızlığın tamamı `bec9101` temelinde de birebir aynı test kimlikleriyle başarısız (küme farkı boş: yeni kırılma 0, tesadüfi düzelme 0). Yani bu değişiklik regresyon üretmiyor. `test_evidence_driven_adaptation_27::test_17` temelde başarısızdı, şimdi geçiyor — gerçek düzeltme, susturma değil; v17/32 tablo iddiası canlı şemaya karşı doğrulandı. TypeScript `tsc` ve `cargo check` temiz.
- Önceki notun eksik bıraktığı nokta: v15/eski şema varsayımı **tek** test değil. Aynı ailede hâlâ bayat olan ve bu turda düzeltilmeyen testler: `test_research_loop_24::test_13`, `test_multi_step_cycle_25::test_13`, `test_multi_action_strategy_26::test_17` (chat_*/network_* tablolarını beklemiyor). Ayrıca mimari substring taraması yapan bayat testler: `test_lab_executor_52`, `test_executor_integration_53`, `test_loop_boundary_integration_54`, `test_kali_executor_62`, `test_kali_channel_64`, `test_vmware_kali_channel_65`, `test_guest_actions_66`, `test_guest_identity_619b`, `test_app_service_mvp_2`, `test_artifact_ui_14`, `test_desktop_integration_mvp_8`, `test_natural_language_terminal_task_36::test_step33...`. Bunlar prose/docstring eşleşmesi veya sonraki adımlarda meşrulaşan kod yolları yüzünden kırık; ürün hatası kanıtı değil ama regresyon sinyalini körleştiriyor. Kalan 38 başarısızlık gerçek Chrome/Burp/Kali altyapısı çalışmadığı için düşen canlı entegrasyon testleri.
- Açık risk: 53 kırık test yüzünden "tam yeşil suite" yok; yeni bir regresyonu fark etmek için her seferinde `bec9101` (veya güncel HEAD) ile küme farkı almak gerekiyor. Sonraki mantıklı kilometre taşı: bu bayat şema/mimari taramalarını güncel v17 ve güncel mimari sözleşmesine göre toplu düzeltmek, sonra BrowserExecutionError kök nedeni.

## İlk kanıtlı bulgu döngüsü — sahip olunan yerel Browser fikstürü

- Görsel GUI sürücüsü geliştirmesi bu tur ertelendi. Mevcut IP/Viewer ve Kali/Burp kod yolu değiştirilmedi. Ayrı, sentetik `auth_boundary` kusurlu/düzeltilmiş Mac loopback hedefi ve kaynak belgesi eklendi; dış program trafiği yok. Kaynak satır 3 `/protected` özel kayıt/anonim 403 beklentisini, satır 5/7 kapsamı ve satır 9 salt okunur `observe.response` iznini gösterir. Kaynak hash'i/onayı projeye bağlıdır.
- Paketli NovaAcceptance sohbetinde iki ayrı izole profil: kullanıcıya gösterilen plan → onay → kontrollü Chrome/CDP → `/` 1, `/public` 1, `/protected` 2 gerçek GET/gözlem. Favicon alt isteği her profilde 4 kez gönderim kapısında reddedildi; `/excluded` 0. Kusurlu varyantta anonim iki ayrı 200 yanıtı sentetik özel işareti içerdi, açık kontrol içermedi; 4 deney/4 clearance, `UNAUTHORIZED_DATA_EXPOSURE` bulgusu `CONFIRMED`, kaynak ve kanıt ID'leri/yeniden üretim/etki sınırı aynı sohbet raporunda. Düzeltilmiş varyantta iki 403, 0 bulgu. Fikstür sayaçları hedefe ulaşan `/protected` isteklerini 2/2 gösterir; paketli DB ağ kararları 4 izin/4 favicon ret ve dört response artifact gösterir. Bu gerçek yerel Browser, Burp/Kali testi değil.
- Bağımsız ikinci istek yeni hypothesis/experiment/tool binding/ExecutionBoundary/ExperimentRunner Gates 0–6 ve Browser wire guard yolundan geçer. `FindingGate.independent_reproduction` insan bayrağına dokunulmaz; yalnız bu owned fixture için iki ayrı tamamlanmış deney, aynı sentetik özel kayıt, açık kontrol, kaynaklı özel sınır kuralı, geçerli evidence/final URL ve tutarlı politika yeniden doğrulanırsa ayrı makine kanıtı `CONFIRMED` açar. Sahte proof `set_gate` ile yazılamaz; tahrif edilmiş artifact doğrulamada düşer. Gerçek programlara bu otomatik statü uygulanmaz.
- STOP ilk üç gözlemden sonra verildiğinde ikinci `/protected` hedefe 0; global EMERGENCY izole kontrol dizinine konduğunda ikinci hedefe 0, `network.send_decision=emergency` ret. Önce gönderilen ilk istek geri alınmış sayılmaz. Eksik tekrar artık `COMPLETED` değil `FAILED` raporlanır. Test: yeni gerçek Browser 4 passed; mevcut program akışıyla 9 passed; etkilenen FindingGate/Browser/görev regresyonu 158 passed, 1 eski sabit v15 tablo sayısı testi güncel v17 şemasına aykırı olduğu için deselected; son parser/finding regresyonu ayrıca 113 passed. TypeScript check ve Tauri release `.app` build başarılı. Son kaynak satırı değişikliğinden sonra iki izole paketli sohbet varyantı kaynaklı raporla tekrar çalıştı; dar final URL/deney tamamlama proof sıkılaştırması daha sonra gerçek Browser testinde geçti. Kullanıcı DB/control/emergency, Burp ve kullanıcı süreçleri korunur.
- Kurulu `/Applications/Nova.app` yeni build ile güncellendi, önceki sürüm `/Applications/Nova.app.previous-20260930-142251` olarak korundu. Kurulu ve imzalanmış build binary SHA256 eşleşir; strict codesign doğrulandı. Production kullanıcı profili kabul için açılmadı.
- Açık sınır: Bu sınıf yalnız sentetik özel işaretli owned fixture üzerinde doğrulandı. Gerçek programın özel veri sınıflaması, roller, kimlik doğrulama, etki, hız/metot kuralları ve bağımsız tekrar güvenle çıkarılamıyor; dış hedeflere aktif test yetkisi yok. Derlenen paket repo Python runtime'ına bağlı. GitGuardian olayı hâlâ açık/doğrulanmamış.

## Canlı masaüstü eylemleri — bu tur

- Kullanıcı gereksinimi bütün araçlara uzanıyor: gerçekten açılan/kapatılan pencere, odak, fare, tıklama, klavye ve değişiklikler canlı görülebilmeli. Arka plan API/ağ eylemine sahte GUI hareketi eklenmeyecek. Mevcut Browser/CDP ve Kali/Burp HTTP yolları henüz insan gibi GUI sürücüsü değildir; Wireshark için çalışan capability yoktur. Bunlar görsel eylem kabulü olarak raporlanmamalı.
- Viewer'ın ilk gerçek kare şartı Kali IP ve Kali/Burp kampanyası için ortak Tauri hazırlık yoluna bağlandı. Viewer kapanması/PAUSE ve kısa bağlantı kaybı yeni terminal dispatch veya ağ gönderimi öncesi durdurur. İlk paketli denemelerde terminalin durmasının nedeni Viewer `POST` heartbeat'inin sunucuda yanlışlıkla `GET` altında işlenmesiydi; route düzeltildi. İzole paketli Nova'da gerçek Viewer→qterminal→IP çıktısı→aynı sohbet sonucu görüldü.
- IP terminali artık görev başlıklı **kendi qterminal** penceresini ve `/proc` PID/komut satırı kimliğini doğrular; Burp'un yalnız görünür penceresini küçültür, sürecini/listener'ını kapatmaz; gerçek X11 fare hareketi/tıklaması ve klavye tuşlarıyla yalnız sabit `/bin/ip -brief address` metnini yazıp Enter'a basar. Okunan metin sabit sözleşmeyle eşleşmezse komut yürütülmez. Eski Burp PID sabiti sonlandırma kontrolünden çıkarıldı; diğer terminaller görev kimliğiyle eşleşmiyorsa sinyallenmez. İzole paketli Viewer'da bu terminal başlığı, yazılan komut, çıktı ve Burp penceresinin küçüldüğü görsel olarak doğrulandı. Bu kanıt yalnız IP terminaline aittir.
- Görev/oturum kimlikleri guest shell launcher kurulmadan doğrulanır ve launcher argümanları shell için kaçırılır; uygunsuz kimlikler VM çağrısından önce reddedilir (2 hedefli test geçti).
- Görev aşamaları gerçek Tauri/audit olaylarıyla aynı sohbet altında gösterilir; Burp backend gönderimi tıklama diye gösterilmez. Guest GUI eylemlerinin ayrı kimlikli, canlı receipt akışı ve Browser/Burp/diğer uygulamalar için doğrulanmış masaüstü sürücüleri açık engeldir. Ekran kareleri arasında gerçekleşen her hızlı tıklamanın görüntüde yakalandığı iddia edilmez. GitGuardian olayı hâlâ açık/doğrulanmamış; yeni OAuth verilmedi. Kullanıcı DB/control/emergency ve Burp süreci korunur.
- İzole paketli Kali/Burp kabulünde ilk uzun guest işi Viewer'ın örtüşen kare istekleriyle takıldı ve `viewer_unavailable` yüzünden hedefe **0** istek ulaştı (güvenli ret). Kare istekleri tekilleştirildi; bayat kare için görünür uyarı ve fail-closed heartbeat eklendi. İkinci denemede gerçek istek hedefe **1** kez ulaştı fakat owned fikstür kaynak belgesi son revision kontrolünden önce kapatıldığı için rapor dürüstçe başarısız oldu. Fikstür yaşam döngüsü rapor sonrası kapanacak biçimde düzeltildi. Üçüncü paketli deneme: gerçek Kali→Burp→owned loopback hedef **1** istek, `RESPONSE_RECEIVED`, rapor `COMPLETED`, 1 gözlem/0 doğrulanmış bulgu; owned fikstür job `TERMINATED`. İki başarısız denemenin raporları da izole SQLite geçmişinde korunuyor.
- Sonra eklenen `test_owned_burp_source_remains_available_through_final_report` sıralamayı izole DB'de denetler. Hedefli terminal/Viewer 47 passed/1 skipped; daha geniş etkilenen regresyon ayrı TMPDIR ile 150 passed/13 live-opt-in skipped; son değişiklikler sonrası hedefli 60 passed/2 skipped ve sıralama testi 1 passed. İlk geniş koşu ortak TMPDIR'deki önceden kalmış `nova_cap_*.png` yüzünden fixture temizliği testinde durdu; dosya silinmedi. TypeScript ve Rust check başarılı; son release `.app` derlemesi başarılı. Kurulu `/Applications/Nova.app` son binary hash'iyle eşleşiyor, ad hoc `codesign --verify --deep --strict` başarılı; eski paket `/Applications/Nova.app.previous-20260930-110455` korunuyor. Son izole paket açılışında başarılı Burp raporu SQLite geçmişinden geri geldi ve Settings yalnız terminal GUI sürücüsünü destekli gösterdi. Dağıtım hâlâ repo Python runtime'ına bağlı, taşınabilir değildir.

## Güncel tur — `a6fc9dd` sonrası bağlantılı kural belgeleri

- Programın kök sayfası ve aynı origin üzerindeki doğrudan **scope/rules** bağlantıları (en çok 4 belge) bounded, salt okunur edinilir. İstek/redirect başına mevcut SSRF denetimi sürer; başka origin, erişilemeyen belge, çelişki, desteklenmeyen metod/zaman/koşul ve eksik izin sohbette açıklama ister, hedef yürütmesi başlamaz. Bağlantı resmî yetkinin bağımsız kanıtı değildir: operatör proje/yerel hedef sahipliğini ayrıca onaylar. Dinamik veya farklı origin platform kapsamı otomatik yorumlanmaz.
- URL/final URL, edinme zamanı, içerik hash'i ve satır alıntısı öneride/raporda görünür. Belge kümesinin revision hash'i aday politika/tekil policy version'a bağlanır. Onaydan önce tüm küme yeniden okunur. Browser wire guard ve gerçek Kali guest Burp tek kullanımlık izin tüketiminden **önce** host kaynakları tekrar okur; değişim/erişilememe politikayı kalıcı `STALE`, izni `DENIED/NOT_SENT` yapar. Rapor kapanışında tekrar kontrol edilir; stale gözlem başarı sayılmaz. Fetch ile ilk byte arasındaki yarış hâlâ vardır; gönderilmiş istek geri alınmaz veya otomatik tekrarlanmaz. Yeni migration yok; v17 korunur.
- İzole localhost/API testleri: bağlantılı iki belge+aynı origin redirect, çelişki, onay öncesi daralma, belge yokluğu, farklı origin redirect, yasak metod, desteklenmeyen hız/koşul: yasak hedef istekleri 0. Gerçek Kali→mevcut Burp→owned Kali loopback fixture: izinli=1, araştırma sırasında kaynak daralması=0 (`STALE`, permit `DENIED/NOT_SENT`), kapsam dışı URL=0; 3 passed. Son deny kaydı değişikliği sonrası daralma ayrıca 1 passed. Burp süreç/ayarları yönetilmedi. Guest authority 33 passed; kural/parser 56 passed; izole Browser/program 21 passed/6 live opt-in skipped; etkilenen wire/IP ilk koşu 77 passed/1 skipped ardından bulunan çelişki birleştirme kusuru düzeltildi ve ilgili 10 test geçti. TypeScript kontrolü ve release app build başarılı.
- **Paketli izole NovaAcceptance.app** gerçek sohbet/proje→3 kaynak kartı→onay→gerçek Kali/Burp HTTP 200→aynı mesajda 1 gözlem/0 doğrulanmış bulgu ve kaynaklı rapor; bağımsız owned receiver sayacı=1. Kapanıp yeniden açıldığında rapor geri geldi, eski onay düğmesi yok. İzole SQLite'da task `COMPLETED`, bir permit `CONSUMED/RESPONSE_RECEIVED`, job `COMPLETED`; kabul fixture'ı ve uygulama kapatıldı. Bu, dış program kabulü veya Viewer'da terminal görsel testi değildir. Kabul DB/control geçici `nova-acceptance-*`; kullanıcı DB/control/emergency/backup değişmedi.
- `/Applications/Nova.app` normal paket güncellendi, strict imza ve build/kurulu binary SHA256 eşleşti. Önceki paket `/Applications/Nova.app.previous-20260929-221808` korunuyor. Kaynak kodu hâlâ repo Python runtime'ına bağlı; portable dağıtım tamam değil. Sonraki engel: resmî platformun farklı origin/dinamik kurallarını bağımsız doğrulayan adaptör ve metot/hız sözleşmesi; dış hedef aktif trafik bu turda yok. GitGuardian olayı **açık/doğrulanmamış**, yeni OAuth verilmedi.

## Güncel tur — `bce21e0` sonrası, normal yerel Kali/Burp sohbet kampanyası

İlk entegrasyon commit: `c87eea0`; son denetimde her normal öneri için onay öncesinde ayrı politika sürümü mint edildi. Aynı kaynaklı sonraki kampanya eski policy/job namespace veya revoked sürümün üzerine yazamaz. Depo https://github.com/MetehanGuven/nova — PRIVATE origin/main; normal push.

- Üretim yolunda marker/`KaliBurpLab`/fixture/receiver sayacı gerekmez. Açık Kali ortamı + kaynakta tek HTTP `127.0.0.1:port` (>=1024, 8080 hariç) + proje + kaynak/sahiplik onayı gerekir. Query/fragment/userinfo, HTTPS, host alias, private LAN/dış hedef desteklenmez. Açık Kali Browser veya Mac Burp isteği yakın başka araca düşmez; kayıtlı Mac fixture Kali'de yürütülmez.
- Kaynak belgesi host'ta, hedef Kali loopback'inde okunur; yerel kaynak için yalnız seçilen URL/peer ve aynı URL redirect sınırı uygulanır. Kaynak onay sırasında hash ile tekrar edinilir; politika yalnız ilgili projeye bağlanır. Onay kartı kaynağın/yerel hedefin kullanıcıya ait olduğunu açıkça atteste eder. Nova kullanıcı hedefini başlatmaz/kapatmaz.
- Politikada kalıcı nonsecret `/tmp/nova-campaign-UUID` job namespace; worker ve STOP/EMERGENCY reconstruction aynı scoped supervisor'ı kullanır. Gates 0–6, guest kimliği, signed tek kullanımlık güncel host kararı, kalıcı tüketim/bütçe/audit korunur. Cold artifact deployment envelope yaratılmadan önce biter: ilk canlı denemede envelope süresi dolmuştu; TTL uzatma/yenileme/retry eklenmedi. Kurulum sırasında STOP sonrası Gates yeni gönderimi reddeder.
- **Gerçek Kali→mevcut Burp→uygulamadan bağımsız owned receiver**, marker olmayan disposable production API testi: izinli GET=1, aynı chat önerisinin replay'i toplam=1; scope=0 (`network.guest_send_denied/control=scope`); STOP=0 (`operational_state`). İlk test harness timeout sınırını aştığı için hedef başlamadan reddedildi; 600s sınırına düzeltildi. Son koşu 3 passed/10 deselected; denial/STOP kontrollü enjeksiyon, guest/Burp/target gerçek. Önceki per-job replay/iki bacak testleri v45 kaydında; bu turun replay'i chat proposal replay'dir.
- **Paketli normal chat yolu:** Settings kabul action'ı veya `/api/lab/local` çağrılmadı. UI'da proje→kaynaklı sohbet→kapsam/onay→Tauri→API→gerçek Kali/Burp HTTP 200→aynı mesajda 1 gözlem/0 bulgu/SATISFIED. Bağımsız owned receiver GET /=1. Onay öncesi app DB'de experiment/job/permit=0; sonra job COMPLETED, tek CONSUMED/RESPONSE_RECEIVED permit ve clearance, audit geçerli. Fixture ayrı test harness DB'sinde TERMINATED; app onu yönetmedi. Normal rapor yalnız signed HTTP response kanıtı verir, olmayan receiver sayacı uydurmaz. Görseller ve ledger/receiver JSON Git dışında `nova-acceptance-3ltjww7a` içinde.
- Testler: target limit 9 passed; marker olmayan source/profile 1 passed (son ortam ayrımı dahil), farklı öneri sürümleri/aynı kaynak hash’i ayrıca 1 passed; son sürüm binding değişikliğinden sonra gerçek Kali/Burp izinli+chat replay ayrıca 1 passed (receiver toplam=1); explicit tool/namespace 2 passed (namespace credential boundary mock). IP/task contracts/owned Chrome source flow 79 passed/1 canlı IP skipped. Authority+controlled executor+eski Burp paketi 70 passed ardından legacy helper authority eksikliği assertion'ında durdu; mock helper'a explicit stub ve authority yokken 0 request testi eklendi. İlk mock URI test 1 passed; kalan helper/capability 5 passed. Bunlar Burp Suite kanıtı değildir. TypeScript/release build başarılı; Python compile/diff check temiz. Canlı IP/Viewer tekrarı yok.
- Normal `/Applications/Nova.app` kapalıyken güncellendi; önceki bundle `/Applications/Nova.app.previous-20260929-190549`. Built/installed binary SHA256 eşleşir, ad-hoc imza strict doğrulandı, acceptance marker yok. Yeni build'deki FinderInfo imza engeli yalnız build ürününde temizlendi. Production kullanıcı profili kabul için açılmadı; testler yalnız geçici DB/control kullandı. Kullanıcı DB/control/emergency/backup ve Burp süreç/ayarları değiştirilmedi. Yeni migration yok, SQLite v17 korunur.
- Sınırlar: yalnız tek read-only HTTP gözlemi; dış hedef/HTTPS CONNECT/scan/redirect/retry yok; sahiplik teknik attestasyonla ispatlanmaz, operatör beyanıdır. GO→ilk byte→Burp forwarding yarışı sürer; UNKNOWN otomatik tekrarlanmaz. Global listener hazır olması job yetkisi sayılmaz. Genel LLM planner ve taşınabilir Python runtime tamamlanmadı. GitGuardian **açık/doğrulanmamış**, OAuth verilmedi. Sonraki adım bu sınırlı normal akışı kullanıcıya ait gerçek yerel program belgesi/hedefle kullanmak; yeni hedef türünü açmadan önce kapsam/kanıt sözleşmesini geliştirmek.

### Önceki izole Burp kabulü (tarihsel durum)

## Güncel tur — `bfdfa33` sonrası, gerçek Burp ve paketli sohbet kabulü

- Salt okunur Kali kontrolü (2026-09-29 11:24 UTC): 127.0.0.1:8080 TCP başarılı; Java/Burp Suite PID 2640983, start_ticks 30347787, gerçek listener sahibi. stdout/stderr kullanıcı terminaline bağlı; erişilebilir düzenli Burp logu/journal hata kaydı bulunmadı. Önceki bağlantı reddinin tarihsel nedeni kanıtlanamadı. Burp yeniden başlatılmadı/yapılandırılmadı. 12:15 UTC son kontrolde aynı boot/PID/start ve hazır listener korundu; journal bind/crash kategorileri 0, bulunan düzenli dosya yalnız bu turun kendi diagnostic kaydıydı.
- Canlı kabul iki somut hata buldu: guest activation görünür dosyaya aktarılırken erken okuma riski ve VMware TLS kurulumu için 2s timeout. Activation artık private geçici dosya→chmod→rename ile yayımlanır; TLS kurulumu bounded 5s, consume/read 2s; 500ms gönderim tazeliği ve Gates aynen korunur. Güvenli aşama/hata türü kaydı eklendi; secret/payload yazılmaz.
- **Gerçek Kali→mevcut Burp→owned Kali loopback fixture:** sekiz senaryo 8 passed/1 deselected. Tek GET=1; replay toplam=1; yasak scope/metot=0; tüketilmiş karar yanıtı kaybı=0/no retry; iki bacak STOP=1/0; redirect kök=1; kayıp guest sonucu=1/UNKNOWN/no retry. Redirect ayrı ikinci gerçek Kali receiver ile yeniden ölçüldü: kök=1/dış=0 (1 passed). Ret/STOP/sonuç kaybı kontrollü enjeksiyon; trafik/proxy/guest kimliği gerçek. Yerel proxy sayıları Burp kanıtı sayılmadı.
- Yeni `KaliBurpLab` yalnız marker doğrulanmış geçici acceptance DB/control içinde açılır; host program dokümanı, Kali hedefi ve Burp proxy ayrıdır. Server-bound kaynak/araç→proje/onay→ExperimentRunner/Gates→canlı guest yetkisi→rapor/aynı sohbet. API testi 2 passed (biri profile guard; biri gerçek Kali/Burp receiver=1). Genel kullanıcı profiline Burp kampanyası açılmadı; global provider genel üretim routing'ini halen unavailable/not verified gösterir.
- **Paketli son NovaAcceptance:** gerçek UI kaynak/onay kartı→asenkron Tauri→üretim HTTP→Kali/Burp→HTTP 200, receiver=1, gözlem=1, doğrulanmış bulgu=0, SATISFIED; aynı proje/mesaj. İzole DB: worker COMPLETED, fixture TERMINATED, tek CONSUMED/RESPONSE_RECEIVED permit, tek tüketilmiş clearance, geçerli audit zinciri. App/backend tamamen kapat/aç: aynı rapor geri geldi, actionable eski onay/yeni permit yok. Görseller Git dışında `nova-acceptance-aub71g2v/burp-final-report.png` ve `burp-restored-chat.png`.
- İlk kabul kopyasında 3s desktop shutdown grace fixture iptalini yarıda bıraktı; owned boot/PID/start doğrulanarak yalnız o fixture TERMINATED yapıldı. Artık fixture tamamlandı yayımlanmadan kapatılır, stop idempotent; son kopyada terminal kayıtlar doğrulandı. Kullanıcı süreçlerine/Burp'a/supervisor'a sinyal gönderilmedi.
- Hedefli yerel TLS authority 9 passed; activation valid/partial/wrong identity/signature 4 passed (Mac kimliği enjekte, gerçek socket); Browser/source flow 7 passed; capability probe 1 passed; IP task 42 passed/1 live skipped; Rust 6 passed; TypeScript ve final release app build başarılı. Paketler örtüşür, toplam diye toplanmaz. Canlı IP/Viewer gerekçesiz tekrar edilmedi; zinciri değiştirilmedi.
- Yeni migration yok (v17 korunuyor); kullanıcı DB/control/emergency/backup dokunulmadı. `/Applications/Nova.app` değiştirilmedi; bundle repo Python runtime'ına bağlı. GitGuardian **açık/doğrulanmamış**, OAuth verilmedi. Kalan sınır: kabul modu dışındaki genel production routing, HTTPS CONNECT/scan/redirect/retry desteklenmiyor; GO→ilk byte→Burp forwarding yarışı sürüyor, atomiklik iddiası yok. Yeni dış hedef trafiği yok.

### Önceki canlı yetki kaydı (tarihsel durum)

## Güncel tur — `06b3569` sonrası, canlı guest gönderim yetkisi

- `docs/GUEST_SEND_AUTHORITY.md`: uygulanan protokol, tasarım eşdeğerleri, güven sınırı ve sayaç tablosu. Scoped VMware transport artık her HTTP yazısından hemen önce pinned TLS/job HMAC üzerinden host kararı ister. Worker boot/PID/start doğrulanır; STARTING job launch öncesi kalıcıdır. Güncel Gates/policy/approval/scope/method/STOP/emergency, bütçe+tek kullanım+audit aynı transaction; epoch/replay/restart reddi, signed sonuç, UNKNOWN/no retry ve iptal hatasının dürüst kaydı var. Envelope hash yetki değil. Mevcut envelope korunur; circular group hash yerine ledger/sidecar bağları kullanılır. Scan/HTTPS CONNECT/redirect/retry kapalı.
- Yerel gerçek TLS+proxy+hedef testleri: izinli/replay/concurrent replay 1; yasak scope/metot/approval/policy/state/emergency/bütçe/kimlik/doğrulama/kanal hataları 0; redirect kök 1/dış 0; iki bacak arası STOP ilk 1/ikinci 0; UNKNOWN 1/no retry. Mac worker kimliği bu testlerde enjekte edilir; gerçek Burp değildir. **STOP GO sonrası gelirse 1 hit** testi kalan yarışı gösterir; consume audit STOP'tan önce. Atomiklik veya önceden gönderimi geri alma iddiası yok.
- **Gerçek Kali:** izole supervisor/foreground loopback fixture testi 1 passed; gerçek Linux worker kimliği, hedef hit=0, owned cancellation/TERMINATED doğrulandı. **Mevcut Kali 127.0.0.1:8080 TCP listener bağlantıyı reddediyor.** Burp sürecine müdahale edilmedi; operatörün mevcut listener'ı hazır etmesi bekleniyor. Sekiz gerçek Kali→Burp sayaç senaryosu opt-in dosyada hazır ama bu yol ölçülmedi. HMAC/TLS remote send kabulü bu engel nedeniyle açık; yerel sayıları gerçek Burp sayısı sayma.
- SQLite v17: iki ek ledger/epoch tablosu; toplam 32 (31 uygulama). İlk pre-v17 backup korunur; additive transaction, tekrar migration, hata rollback ve offline v16 geri dönüş izole test edildi. `docs/SQLITE_V17.md`. Kullanıcı DB/control/emergency/backup değiştirilmedi.
- Testler (örtüşür, toplam diye toplanmaz): authority+supervisor son koşu 54 passed/10 deselected; authority+audit+budget son değişiklikler 51 passed; Browser/IP task 150 passed/1 live IP skipped; diğer etkilenen Burp/Kali/adapter/program/coordinated regresyon 157 passed/8 deselected. Daha önce wire/gerçek Chrome ve local HTTP flow 163 test geçti; eski tablo sayısı assertion'ı düzeltildi. Yeni süreçler arası 60 audit append zinciri geçerli. Hata/politika enjeksiyonları kontrollü; canlı Kali fixture ayrı yukarıda.
- Release Nova.app build başarılı. Yeni kalıcı marker ile yalnız izole NovaAcceptance açıldı: backend Connected, DB v17, remote jobs=0/permits=0. Settings'te gerçek Burp listener/data-plane **Not Verified / Unavailable** görsel doğrulandı. Kanıt geçici `nova-acceptance-npno1bg1/packaged-burp-unverified.png` içinde, Git dışında. Normal kapanışta app/backend süreçleri yok. `/Applications/Nova.app` değiştirilmedi; paket hâlâ repo Python runtime'ına bağlı. Paketli sohbet Burp'a yönlendirilmedi; kampanya Browser yolunda.
- IP/önce Viewer zincirine dokunulmadı, sebepsiz canlı IP tekrarı yok. Yeni geniş dış araştırma yok. GitGuardian olayı **açık/doğrulanmamış**, OAuth verilmedi. Sonraki en küçük adım: mevcut Burp listener hazır olduğunda opt-in sekiz Kali fixture receipt senaryosunu çalıştırmak; sonra paketli Burp routing/kabulünü doğrulamak. O zamana kadar Burp Ready değil.

### Önceki aşama 1 kaydı (tarihsel durum)

## Güncel tur — `7457d99` sonrası, yalnız aşama 1

- Gates 0–6 korunuyor. Yeni `NetworkRequestGuard`, Browser CDP Fetch ve yerel Burp proxy/guest-client socket gönderiminden önce ayrı bağlantıdan RUNNING, tam emergency dosya adları, tüketilmiş gate clearance, approval, güncel session/proje politika bağları/hash/lifecycle/izin, gerçek HTTP metodu, URL kapsamı ve kalıcı PROGRAM/SESSION/wire CALL bütçelerini kontrol eder. Bütçe I/O sonrası state/policy/project/approval tekrar okunur. Mevcut web sözleşmeleri yalnız GET/HEAD; bilinmeyen metot reddedilir. Query/fragment/userinfo audit'e yazılmaz. Gönderim izni teslim kanıtı değildir; başarısız send girişimlerinin bütçesi iade edilmez.
- CDP ana belge/redirect/alt istek aynı denetime girer. Interception/worker setup hatası owned Chrome'u durdurur. Burp approval/session doğrulama exception'ı yutulmaz; ilk bacak gönderildiyse ikinci engellendiğinde ilk cevap ve `comparison_aborted` korunur. Proxy NO_PROXY bypass yapmaz, redirect takip etmez, outbound header allowlist kullanır.
- **Sınır:** uzak Kali guest'te canlı host yetki kanalı yok. VMware/supervisor Burp gönderimi, opaque scan REST ve HTTPS CONNECT açık hata ile kapatıldı; hazır listener yürütme yetkisi sayılmaz. Gerçek Kali Burp Suite veri yolu paketli sohbetten çalıştırılmadı; chat kampanyası halen yalnız yerel Browser'a bağlı. Guest artefact deploy edilmedi. STOP daha önce gönderilmiş paketleri geri alamaz; son kontrol ile CDP/socket devri arasında OS zamanlama aralığı vardır, atomik cross-process cancellation iddiası yok.
- İzole gerçek sayaç kanıtı: Chrome izinli kök=1/gecikmeli GET=1; kapsam dışı redirect kök=1/dış=0; POST kök=1/POST=0; STOP/session-global emergency/revoked/stale/project/budget kök=1/gecikmeli=0; doğrulama hatası kök=0. Yerel gerçek forwarding proxy ve yerelde çalışan guest client: izinli/redirect proxy=1/hedef=1/dış=0; STOP/emergency/revoked/project/budget/doğrulama hatası proxy=0/hedef=0. Bütçe sırasında proje değişimi de 0/0. İki bacakta STOP ilk=1/ikinci=0. Bunlar Burp Suite değil, gerçek localhost socket testleridir.
- Test: yeni wire dosyası başlangıç tam koşu 30 passed; son ekler/değişiklikler hedefli 1, 21 ve 5 passed (örtüşür; toplam diye toplanmaz). Birlikte 38 farklı senaryo test edildi. Etkilenen executor/task/local-flow regresyonu 179 passed/1 canlı Kali skipped; Burp envelope/onay/bütçe alt kümesi 17 passed. Son üretim HTTP→gerçek Chrome→SQLite rapor/history testi ayrıca 1 passed. CDP setup/capability hataları mock; diğer hit-count testleri gerçek Chrome/socket, hata/politika değişimi kontrollü enjeksiyon.
- Paketli izole NovaAcceptance: gerçek chat onayı→Browser→200/200/403, 3 gözlem/0 bulgu; audit 6 send kararı (3 izin/3 ret), 3 tüketilmiş clearance. Kapanış/açılışta rapor geri geldi. İlk açılışta geçici backend timeout, normal yeniden açılış başarılı; nedeni kesinleşmedi. Son TypeScript/Tauri app build başarılı; yeni izole pakette Burp `Unavailable/live authority channel unavailable` açıklaması görsel doğrulandı. Görseller iki geçici `nova-acceptance-*` profilde, Git dışında. Backend/process kapanışı doğrulandı. `/Applications/Nova.app` bu tur değiştirilmedi; built app repo Python runtime'ına bağlı.
- Yeni migration yok; kullanıcı DB/control/emergency/backup ve Burp/kullanıcı süreçleri değiştirilmedi. IP→önce Viewer→terminal zinciri koduna dokunulmadı; sebepsiz canlı IP tekrarı yapılmadı. GitGuardian olayı **açık/doğrulanmamış**, OAuth verilmedi. Sonraki somut engel: gerçek Kali Burp için guest socket anında canlı yetki protokolü ve paketli yol kabulü; aşama 2/3 uygulanmadı.

### Önceki ürün kabulü (aşağıdaki kayıt korunmuştur)

Depo: https://github.com/MetehanGuven/nova — PRIVATE origin/main; normal push, geçmiş yeniden yazılmadı. `9136e70` üzerine bu tur uygulandı. `20a4e5a`: kabul izolasyonu/checkpoint yarış düzeltmesi. Runtime veri, bundle ve görseller Git dışında.

## Doğrulanan ürün

- Tek ana sohbet; solda proje/konuşmalar; sabit composer, okunabilir onay/kaynak/rapor, katlanmış teknik ayrıntılar. Karanlık tema, boş/disabled/busy/error/odak durumları düzeltildi. Gerçek paketli NovaAcceptance.app üzerinde görsel inceleme ve Enter/Shift+Enter kabulü yapıldı; ayrıca screen reader kabulü yapılmadı.
- IP: onay → native Tauri prepare-only production API (henüz experiment/job/executor yok) → authenticated Viewer → gerçek görüntü decode/paint/görünürlük → terminal API → aynı session/proje/mesaja değerlendirilen IP kanıtı. Viewer hazır değilse komut başlamaz; sahte yazma animasyonu yok. TTL/replay/global emergency/scope/onay/clearance/job/ExperimentRunner/Gates korunur.
- Paketli gerçek Kali testi: `s-kali-062def9f09`, `/bin/ip -brief address`, canlı görüntü/0 job ve sonra yeni görev banner'lı qterminal/çıktı görüldü. Native ready/request epoch-ms `1790587621676`: aynı milisaniyede sıralı çağrılar. Kabul profilinde 24 görüntü ve `visual/ip-sequence.json`; timestamp screenshot isteğinin başlangıcıdır. `ip-sequence-1790587621629.png` canlı/0 job, `ip-sequence-1790587634307.png` yeni task/çıktı. Önceki API başarısı görsel kabul sayılmadı; yeni yürütme sıra değişikliği içindi.
- Viewer Close Console kusuru düzeltildi: event içinde senkron destroy/unlisten kaldırıldı; native/JS çift kapatma ayrıldı. Son pakette kapanıştan sonra başka projeye geçiş başarılı.
- Kaynak edinme salt okunur/bounded/SSRF kontrollü; URL/zaman/hash/alıntı/satır provenance. URL veya sayfa içeriği yetki değildir. Eksik/çelişkili kapsam/izin soru ve yürütme engeli verir. Gerçek Mozilla web bug bounty sayfası 200 edinildi; ayrı kapsam kaynağı gerektiğinden CLARIFICATION_REQUIRED. Dinamik program kapsamlarının eksiksiz çıkarıldığı iddiası yok.
- Paketli owned fixture: ayrı Mac program/hedef → proje onayı/politika → controlled Chrome/CDP/Gates → 3 gerçek HTTP gözlemi (200/200/403), 0 doğrulanmış bulgu, kanıtlı yerel rapor. Gözlem/bulgu/kayıtlı hipotez ayrı. Burp 8080/Kali loopback hedef değil. Kaynak-only okuma ve aynı projenin SQLite raporunu okuma da paketli doğrulandı; yeni kampanya üretmez. Görsel: `visual/final-chat-report.png`.

## Amaç, persistence ve güvenli kabul

`docs/TASK_CONTRACTS.md`: amaç/hedef/ortam/capability/kapsam/beklenen kanıt sunucuda bağlı. Yakın komut fallback yok; exit 0 tek başına başarı değil. Uzak hedef IP isteği Kali ortamından ayrı tutulur; hedef/kapsam/capability ve ham IP adresi/arayüz/aile kanıtı değerlendirilir; kesilmiş worker tamamlandı sayılmaz. Belirsiz ağ cihazları/ortam/kapsam soru; açık Kali keşfi, Mac IP, arbitrary shell/public IP/aktif web testi desteklenmiyor. Birleşik amaçlar netleştirilir. Ortam-only cevap aynı konuşmanın eksik alanını doldurur; fresh proposal/onay gerekir. “Evet” yetki değildir. Genel LLM planner bağlı değil; konservatif deterministic fallback, model indirilmedi. Son packaged uzak hedef IP isteği UNSUPPORTED/no execution; yeniden açılışta aynı mesaj geri geldi. Durum satırı yalnız en son isteği anlatır, eski başarılı task sonucunu yeni reddedilmiş isteğe taşımaz. Uzun amaç/hedef kartı metin sarımı gerçek pakette düzeltildi (`visual/final-remote-target.png`).

Authoritative SQLite v16 korunuyor, localStorage tam geçmiş kaynağı değil. Yeni migration yok. İzole v15→v16 üç tekrar açılışında eski kayıt/ilk backup korundu; offline geri dönüş `docs/SQLITE_V16.md`. Tam app/backend kapanışından sonra izole 2 proje/5 konuşma/27 mesaj/3 task satırları birebir aynı; eski öneri yürütülemez. History initialization tek Promise.

Önceki default DB v16/üç boş sohbet nedeni: GUI aracının kapalı production app'i environment olmadan açması. Artık ayrı bundle ID + kalıcı marker/sentinel + sabit geçici DB/control; invalid/missing marker veya symlink fail-closed (`tools/prepare_acceptance.py`). Backend DB/control eşleşmeleri true; kullanıcı/kabul session kesişimi 0. Kullanıcı backup/control değişmedi; backup'taki 23 tablo satırı korunuyor, ilave önceki kayıtlar silinmedi. Immutable ana dosya/WAL farkından tüm kullanıcı DB byte-identik denmez. Ayrıntı: `docs/ACCEPTANCE_ISOLATION.md`.

Son doğrulanan bundle `/Applications/Nova.app` olarak kuruldu; önceki paketler korundu; son backup `/Applications/Nova.app.previous-20260928-135114`. Kurulan ve build edilen binary hash eşleşmesi doğrulandı; production kullanıcı profili kabul için açılmadı.

## Testler / kalan sınırlar

Regresyon 300 passed/2 live-opt-in skipped; ek checkpoint/controlled executor/Viewer paketi 139 passed. Son plan/UI/Viewer alt kümesi 212 passed/1 skipped; context dahil task contracts 25 passed; son IP/program alt kümesi 48 passed/2 skipped. Devam turunda uzak hedef ayrımı: task contracts/IP 72 passed/1 skipped; hedef/kapsam sonuç ölçütü ve UI 128 passed. Paketler örtüşür, sayılar toplanmaz. Node/controller 8 passed (mock bridge), Rust 6 passed; TypeScript/release Nova.app build başarılı. Gerçek packaged Kali/Chrome kabulü mock değil. Checkpoint eşzamanlı 60 kaydı atomik INSERT SELECT ile doğrulandı.

GitGuardian: `4bbece9` fixture düzeltmesi gönderilmişti; gerçek olay dosya/satırı OAuth olmadan eşleşmedi. Olay KAPATILMIŞ DEĞİL; yeni OAuth verilmedi. Genel model planner, dinamik resmî kapsam edinimi, Burp data plane/dış kampanya ve taşınabilir Python runtime açık sınırlar.

Tek insan senaryosu: izole kopya → cihaz keşfinde soru/no execution → IP/onay/önce canlı Viewer/sonra terminal/aynı mesaj → owned program onayı/gözlem/rapor → kaynak-only/kayıtlı rapor → öneriyi onaylamadan kapat/aç → geçmiş/sonuç korunur, eski öneri yürütülemez. Sonraki iş: mevcut modelle sözleşme bağlı planner ve doğrulanabilir resmî kapsam edinimini genişletmek.
