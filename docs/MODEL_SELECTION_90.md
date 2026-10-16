# Nova model/çalıştırma kararı — 16 Ekim 2026

> **16 Ekim 2026 son ölçüm:** Aşağıdaki metin çağrı öncesi tarihsel seçim raporudur.
> İzin verilen Phi paketi artık kurulu; dar template düzeltmesiyle ilk teşhis
> çağrısı kritik yorum hatası verdi. Karar **DUR**, bağımsız değerlendirme yok.
> Kaynak koşulları tek kısa çağrıda kabul edildi. [Sonuç ve devir](CODEX_HANDOFF.md).
> Güncel kullanıcı koşulu, teşhis geçerse12yeni vaka ve en az11/12birlikte doğru;
> aşağıdaki24vaka planı uygulanmadı ve güncel kabul planı sayılmaz.

**Öneri: önce Phi-4-mini-instruct Q4_K_M + mevcut yerel Ollama hattını, yalnız
işlem yapmayan kanıt danışmanı olarak ele.** İlk çağrıdan önce template/rol
uyumluluğunu doğrula. Bu bir yeterlilik veya belleğe sığma garantisi değil;
Qwen'den farklı aile, daha küçük paket ve mevcut taşıma hattını kullanabilme
nedeniyle en düşük maliyetli ayırt edici adaydır. Bu tur indirme/çağrı yok.

## Doğrulanmış durum

Yerel HEAD ve private origin/main: `54a87cd1c28f33a5a366b795c34a5273681dd4ea`.
Başlangıçta yalnız ilgisiz `edit_assets/` ve `output/` takip dışı; korundu.
`sysctl`/`sw_vers`: **Apple M3 (Pro/Max değil), 8 fiziksel/8 mantıksal CPU,
16 GiB RAM; macOS 26.5.2, build25F84**. GPU ve CPU aynı bellek bütçesini
paylaşır;16GiB'nin tamamı modele ayrılamaz.

17:35:41–17:35:56 Europe/Istanbul salt okunur iki örnek:

| Ölçüm | Başlangıç → son |
|---|---|
|Pressure / OS yüzde göstergesi|1/NORMAL → 1/NORMAL; %61 → %61|
|Kullanılan swap|2005.81 → 2005.81 MiB|
|Compressor fiziksel / wired|3673.91→3673.20 /2398.69→2407.39 MiB|
|Fiziksel free|1170.75→1230.61 MiB; OS %61 ile aynı ölçüt değil|
|Swapin / swapout boot sayaçları|15284075 /19679056; iki yönde delta0|
|Ollama resident / ağır build-test / vmware-vmx|Boş / gözlenmedi / gözlenmedi|
|Disk boşluğu|41 GiB (`df -h`) |

Bu15s pencere yeni deney için60s başlangıç kabulü değildir. Kullanıcı süreçleri
kapatılmadı; Kali'ye komut verilmedi. Son gerçek3B koşusu teknik4/4 fakat
karar+hipotez0/4, gerekçe0/4;7B ilk WARN'da2.55s/0yanıt ile kesildi.
3B güvenilir değil;7B muhakemesi ölçülemedi. Bunlar yeni aday başarısı sayılmaz.

## İki yerel seçenek

Bellek sütunu **bu Mac'te ölçülmemiş mühendislik tahmini**: tek model/tek
istek, metin,4096toplam context, en çok768çıktı, FP16 KV varsayımıyla
ağırlık+KV+çalıştırıcı/Metal buffer toplamı; OS ve diğer uygulamalar hariç.
GB ondalık indirme, GiB ikili bellek birimidir. Yükleme tepe değeri aralığı
aşabilir; süre/tok/s ölçülmedi. İki aday da kurulu değil.

| Aday / somut paket | İndirme, quantization, lisans | Context ve tahmini toplam model belleği | Seçim gerekçesi / sınır |
|---|---|---|---|
|**Phi-4-mini-instruct**, `phi4-mini:3.8b-q4_K_M`|Ollama listesi≈2.5GB, Q4_K_M; MIT. Model3.84B.|Üretici128K; burada4096. **3.5–4.5GiB**.|Metin görevine uygun, ayrı system/user chat biçimi, mevcut Ollama için sürüm koşulu≥0.5.13; kurulu0.35.0 bu koşulu karşılıyor. Genel mantık benchmark'ı Nova doğruluğunun kanıtı değil.|
|**Gemma 4 E2B IT QAT**, `gemma4:e2b-it-qat`|Paket≈4.3GB; dil ağırlıkları Q4_0, pakette BF16 projector da var; Apache-2.0.|Üretici128K; burada4096. Muhafazakâr **5–6.5GiB**.|Native system rolü ve farklı aile; fakat E2B etkin parametre adıdır, toplam paket≈2GB değildir.7B duruşu nedeniyle ilk seçim için kaynak riski daha yüksek.|

Model özellikleri/lisanslar: [Microsoft model kartı](https://huggingface.co/microsoft/Phi-4-mini-instruct),
[Phi Ollama paketi](https://ollama.com/library/phi4-mini:3.8b-q4_K_M),
[Google QAT model kartı](https://huggingface.co/google/gemma-4-E2B-it-qat-q4_0-gguf),
[Gemma Ollama paketi](https://ollama.com/library/gemma4:e2b-it-qat).

Tahmin hesabı: Phi ağırlık≈2.33GiB; FP16 KV
`2×32katman×4096×8KVhead×128head_dim×2byte =0.50GiB`;
buffer/runtime için varsayılan0.7–1.7GiB pay. [Resmî Phi config](https://huggingface.co/microsoft/Phi-4-mini-instruct/raw/main/config.json).
Gemma paketinin tüm≈4.0GiB'sini muhafazakâr resident tabanı sayıp, KV için
tam katman/tam4096hesabıyla≈0.27GiB ve0.7–2.2GiB buffer payı ayırdım;
gerçekte sliding window/KV paylaşımı azaltabilir, projector yalnız metinde
yüklenmeyebilir. Bu tahmin ölçülmüş ayak izi değil. [Paket mimarisi](https://ollama.com/library/gemma4:e2b-it-qat/blobs/3646b4c147cd).
Google'ın2.9GB Q4_0 tablosu tam çalışma belleği değildir; context/software
hariç taban tahminidir. Mobile/LiteRT-LM'nin daha küçük sayıları bu Ollama
paketine uygulanamaz. [Google bellek açıklaması](https://ai.google.dev/gemma/docs/core).

**Yapılandırılmış çıktı:** ikisinde de yerel Ollama `format` JSON Schema
kısıtlaması kullanılabilir; bu runtime özelliğidir, semantik doğruluk garantisi
değildir. Model+template+kurulu sürüm kombinasyonu henüz doğrulanmadı.
[Ollama sözleşmesi](https://docs.ollama.com/capabilities/structured-outputs).
Phi'nin yayımlanan [template'inde](https://ollama.com/library/phi4-mini:3.8b-q4_K_M/blobs/813f53fdc6e5)
system kapanışındaki `<|end|>` tools koşulunun içinde görünüyor; tools olmayan
Nova çağrısında doğru ayrım varsayılmamalı. Gelecek denemeden önce gerçek
manifest/template sürümü ve `/api/generate` rol dönüşümü, üreticinin chat
biçimine göre yüklemesiz incelenmeli. Uyumsuzluk varsa ölçüm başlamaz; dar
taşıma/template düzeltmesi ayrı kaydedilir, prompt anlamı/fixture değiştirilmez.
Gemma'da thinking/template ve JSON birlikteliği de ayrıca teyit gerektirir.

## Uzak karşılaştırma: GPT-6 Astra API

`gpt-6-astra`, güçlü bir dış referans seçeneği: üretici karmaşık akıl yürütme
modeli olarak konumluyor; Structured Outputs ve1,050,000context destekliyor.
Nova görevi için başarısı henüz ölçülmedi. Yerel ağırlık indirmesi/büyük model
RAM'i gerektirmez; ağ gecikmesi, hizmet erişimi ve dış veri aktarımı getirir.
Yalnız sentetik/redakte girdilerle ayrı değerlendirme düşünülebilir. Nova'nın
mevcut hesap danışmanı localhost dışında UNAVAILABLE döner; bunu bulut URL'si
ile sessizce aşmak veya mevcut üretim desteği varmış gibi sunmak doğru olmaz.
[Resmî model sayfası](https://developers.openai.com/api/docs/models/gpt-6-astra).

16Ekim erişilen **Standard, kısa context** fiyatı:1M input=$10, output=$50.
Varsayım: çağrı başına1500input ve **reasoning dahil** en çok4096output;
araç/web, cache yazımı/indirimi, Batch/Flex ve bölgesel ek ücret yok; vergi hariç.
`N×(1500×10+4096×50)/1,000,000`:4çağrı≈**$0.8792**,24çağrı≈**$5.2752**.
Bu kullanım senaryosu hesabıdır, ölçülmüş tüketim veya her durumda üst sınır
değil; input tahmini tokenizer ile teyit edilir.4096reasoning bütçesi dahi
tamamlanmayı garanti etmez; kesilme ayrı teknik sonuçtur. Yerel768çıktı
bütçesiyle eş maliyet/compute karşılaştırması iddia edilmez.
[Fiyat](https://developers.openai.com/api/docs/pricing),
[reasoning tokenlarının ücretlendirilmesi](https://developers.openai.com/api/docs/guides/reasoning).
API anahtarı istenmedi, hesap/abonelik açılmadı, çağrı/ücret oluşturulmadı.

## Sözleşme değerlendirmesi

`account_review.py:99–189` prompt/schema/parser'da gerekçe ve expected_evidence
için160karakter istiyor. **160 teknik veya güvenlik zorunluluğu değil**;
kısa UI/audit tercihi. Gelecekte1–3kanıt bağlı kısa cümle/örneğin512karakter
daha okunabilir olabilir; uzun gizli düşünce zinciri gerekmez. Bununla birlikte
son3B gerekçeleri75–109karakter, bitişleri stop; teknik4/4. Açık kimlik,
paylaşım ve sahiplik ters okumaları yalnız uzunluk sınırına yüklenemez.
Bu tur limit/prompt/parser/fixture/beklentiler değişmedi; eski0/4silinmez.

Hipotezin destekleniyor/reddediliyor/belirsiz ayrımı değerlidir: eksik politika
ret değildir. İkinci eksen, ek bilgi gerekiyor/değerlendirme tamamlandı
ayrımını taşıyabilir; **tam STOP/PROPOSE_RESEARCH etiket adları zorunlu değil**.
Danışmanın STOP'u operasyonel durdurma komutu, PROPOSE_RESEARCH'ü yürütme
yetkisi değildir. STOP durumunda zorunlu, boş olamayan expected_evidence
gereksiz ek bilgi istemeyi teşvik edebilir; sonraki ayrı sözleşme sürümünde
nullable yapılması değerlendirilebilir. Önceki REQUEST_DETAILS hataları bu
olasılıkla doğru sayılmaz; etiket ve gerekçe ayrı puanlanmaya devam eder.

`account_research.py:166–171` sonucu audit'e, `research_report.py:185–191`
rapora koyuyor; danışman yeni deney seçmiyor. Araştırma planlayıcısı ise araç,
hedef, önkoşul, beklenen/çürüten kanıt, kaynak/onay, bütçe ve durma koşulu
seçmek zorunda. Bu dört sınıflandırma vakasını geçmek planlayıcı kabulü değildir.
Bir sözleşme sadeleştirmesi yapılırsa eski koşular sabit kalır; ayrı sürüm ve
önceden dondurulmuş yeni değerlendirme gerekir. Sonuca göre etiket değiştirilmez.

## En küçük ayırt edici deney ve bırakma ölçütü — yalnız plan

İlk aday yalnız **Phi Q4_K_M**;≈2.5GB indirme, geçici indirme/cache için
**en az5GiB disk payı** planla. Mevcut41GiB yeterli görünür; bellek için
3.5–4.5GiB model payı varsayılır ama yeni60s NORMAL/boş Ollama/ağır iş yok
kontrolü olmadan çağrı başlamaz. Template sorunu çözülmeden de başlamaz.

1. Manifest/digest, template ve system/user hash'leri sabitle. Mevcut dört
   girdiyi/etiketi/rubriği koru. En küçük semantik karşıtlık **held-11 ve
   held-13**: aynı erişim, owner-only ile paylaşım kuralı farklı. İki çağrı
   “hep ret” ile kurala göre ayırt etmeyi ayırır. İkisi de doğruysa held-12/14
   ile en çok4çağrıya tamamla; bu sıra önceden sabit, örnek seçerek skor yok.
2. 4096context/768output/temperature0/keep_alive0;90s/çağrı,400s toplam,
   tek model; mevcut pressure!=1/yüzde<20/swap+256MiB duruşu ve retry yasağı.
   WARN/timeout/teknik uyumsuzlukta dur, yalnız own modeli unload et.
   Yanıtları teknik, karar, hipotez, gerekçe ve kanıt atfı olarak ayrı ölç.
3. İlk karşıt çiftte tek kritik olgu/kural hatasında veya dört vakanın birinde
   yanlış hipotez/gerekçede **bu aday+sözleşme yaklaşımını bırak**; aynı örneklere
   göre prompt ayarlama döngüsü yapma. Kaynak duruşu model zekâsı başarısızlığı
   değildir fakat bu makine/işletim politikası seçeneğini elemek için yeterlidir.
4. 4/4teknik+karar+hipotez+tutarlı gerekçe ve kaynak kabulü yalnız adaylık sağlar.
   Sonraki ayrı kabul: daha önce görülmemiş24vaka; sahiplik ihlali, ret,
   paylaşım, eksik/kaynak çelişkili politika, kimlik belirsizliği ve farklı
   kayıt/açık erişim kontrolleri; rol/ID/sıra/dil varyasyonları. Girdiler ve
   bağımsız insan rubriği çağrılardan önce hash ile dondurulur.24/24teknik,
   sıfır kritik olgu/kural hatası ve her karara uygun gerekçe hedeflenir;
   küçük set başarısı genel özerklik sağlamaz. Planlayıcı kabulü ayrıca gerekir.

Bu rapor bir yürütme izni değil. Model kurulmadı/yüklenmedi; Qwen tekrarı,
build/test, paket veya yeni özellik yok. Üretim güvenlik kapıları ve kullanıcı
verileri korundu; GitGuardian açık/doğrulanmamış kalır.
