# Gemma 97 — izinli yerel karşılaştırma

Tek paket `gemma4:e2b-it-qat`; yalnız sentetik/işlem yapmayan danışman.
Üretim router/model/yetki ve fallback yollarına bağlanmaz. No retry.

`bundle.json`, 95/96 dondurulmuş materyallerinin hash doğrulanmış deney
kopyasıdır. Beklenti/rubrik ve açılmamış kayıtlar payload'a katılmaz. Eski
manuel sonuçlar değişmez ve bu koşunun skoruna eklenmez. Manuel96'nın mevcut
`research.manual_lab` motoru yalnız kayıt açma ve teknik doğrulama için kullanılır.
Bu motor dosyası mevcut içerik korunarak bu deneyin gerekli kaynak bağımlılığıdır.

Ayarlar PLAN.json içinde çağrı öncesi sabittir: 32768 context, 2048 çıktı,
think=false, temperature=1/top_p=.95/top_k=64, seed=97, stream=false, keep_alive=0.
Native Gemma4 renderer/parser ile system/user ayrı; yalnız final JSON puanlanır.
UTF-8 byte-fallback tabanlı muhafazakâr üst sınır (şema ve 1024 ek pay dahil)
her tam girdinin +2048 çıktı ile context'e sığmasını kontrol eder. Bu gerçek
ölçülmüş tokenizer sayımı değildir; dönen prompt_eval_count ayrıca kaydedilir.
Context, azami yerel 128K yerine sınırlı karşılaştırmanın aşamalı girdileri için
32K seçildi. Etkin paralellik/KV/flash-attention değerleri bilinmiyorsa null kalır.

Sıra: held-11, held-13; ikisi geçerse 12 Referans95; eşikler sağlanırsa üç
Manuel96 senaryosu. En fazla 26 çağrı; 120s/call, baseline başlangıcından
1800s duvar bütçesi, her deneme gönderimden önce kalıcı kaydedilir. Devam
etmek için ayrı Codex AI inceleme kaydı gerekir; insan uzman onayı sayılmaz.
Bir kritik yanlış yorum veya teknik/kaynak kesilmesi koşuyu durdurur. Kesilme
anlamsal başarısızlık sayılmaz; otomatik düzeltme/tekrar/başka model yoktur.

İlk baseline >=60s NORMAL, resident boş, ağır build/test ve aktif VM yok;
swapout artışı yok. Önceki pressure!=1/free<20/swap+256MiB korumaları aynıdır.
Her çağrı sırasında ~1s örnekleme: pressure, OS gösterge, compressor/vm_stat,
swap I/O ve Ollama /api/ps tahsisleri. Örnekler arası tepe yokluğu garantilenmez.
Worker kesilirse yalnız bize ait süreç sonlandırılır. Sadece deney modeli unload
edilir; resident listesi ve toparlanma kaydedilir. Kullanıcı süreçleri korunur.

`prepare`, `baseline`, tek `call CASE`, ayrı `review FILE`, `finish` modları
vardır. OUT/PLAN mevcutken başlangıç tekrarlanamaz. Bu tek seferlik ölçümün
kaynak/sonuç kaydıdır; üretim entegrasyonu veya genel değerlendirme hizmeti değildir.
Çevrimdışı hedefli testler: 5 passed; canlı çağrıyla eşzamanlı test/build yok.
