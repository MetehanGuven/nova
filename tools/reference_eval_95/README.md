# Referans 95 — yalnız çevrimdışı hazırlık

`adapter.py` ayrı sentetik değerlendirme modülüdür; üretim provider/router'ına
kaydedilmez. Yalnız mevcut `FakeTransport` kabul edilir; endpoint `.invalid`dır.
Anahtar okuyucu, canlı HTTP transport, ücretli koşu CLI'ı veya model indirme yolu yoktur.

`inputs.json` modele gidebilecek 12 yeni bağlamı ve değiştirilmemiş iki geliştirme
kontrolünü içerir. `expectations.json` ve `rubric.json` yalnız puanlayıcıya aittir;
adaptör bunları payload'a katmaz. `manifest.json` dosyaları, mevcut üretim
sözleşmesini ve deterministik baseline kaynağını hash ile dondurur.
`system.txt` değerlendirmeye özel v2 sözleşmesidir. Önceki üretim kopyasındaki
anonim erişim, zorunlu tekrar ve eksik-politika hükümleri şüphe ile teyidi
karıştırdığı için çağrı öncesi anlam incelemesinde düzeltildi.
Wire şemasında yalnız `uniqueItems` çıkarılır; aynı koşul yerel `parse_review`
ile zorunlu kalır. Üretim promptu/gate’leri, girdi olguları, etiket kümesi ve 160 karakter sınırı
korundu. Değerlendirme user mesajı artık tüm bağlamı taşır: önceki access_matrix
tekrar öznesinin A ile ilişkisini ve sahiplik rol eşitliklerini eksik aktarıyordu.
Beklentiler/rubrik modele eklenmez. Bu açık sözleşme revizyonu eski model
sonuçlarının yeniden puanlanması veya model çıktısına göre ayar değildir.

Kalıcı SQLite ledger ayrı deney yolunda açıkça oluşturulur; tekrar açmak limitleri
sıfırlamaz. Kilit çağrı boyunca tutulur; gönderimden önce tam pay ayrılır:
3000 girdi, 8192 çıktı, 447.100.000 nano-USD. 14 çağrı toplamı $6,2594'tür.
Çağrı/token/$6,26 limitleri yalnız daraltılabilir. Aynı vaka ikinci kez gönderilemez.
Crash sonrası ACTIVE giriş yeniden gönderimi engeller. Teknik hata/timeout kalıcı
durma üretir; rezervasyon iade edilmez. 120s duvar sınırı yalnız bize ait sahte
transport işçisini sonlandırır. SDK kullanılmaz; retry döngüsü yoktur.
Thinking blokları final JSON'dan ayrı tutulur; usage kategorileri ve sunucunun
model kimliği kaydedilir. Teknik geçerlilik anlamsal başarı sayılmaz.

**Token sayımı sınırı:** Testlerde tam payload hash'ine bağlı
`Count(source="fake-full-render")` kullanılır; bunlar gerçek tokenizer ölçümü değildir.
Doğrulanmış model/şema/mesaj çerçevesi sayımı olmadan gerçek gönderim mümkün değildir.
Yerel karakter/kelime veya yalnız metin token sayımı yeterli kabul edilmez.
[OpenAI belgesi](https://developers.openai.com/api/docs/guides/token-counting)
tam istekte şema ve rol sınırlarının ayrıca sayılması gerektiğini açıklar.
Planın yerel tam-sayım varsayımı bu tur doğrulanamadı; bu engel gizlenmedi.
Gelecekte yalnız açık onayla, tam sayım doğrulaması veya ayrıca onaylanan resmî
token-count ön kontrolü ve bunun istek/maliyet bütçesi ele alınmalıdır.

**İnsan kontrolü BEKLİYOR:** Vaka/beklenti/rubrik yazarı Codex. İnsan denetçi
henüz belirlenmedi, kontrol yapılmadı. `HUMAN_REVIEW_TR.md` sade Türkçe tablodur.
Denetçi her beklentiyi gerçek girdi/kaynak maddesiyle kontrol edip adını, tarihi,
itirazlarını ve onaylanan manifest hash'ini ayrı bir kontrol kaydına yazmalıdır.
Düzeltme olursa model çağrısından önce hash'ler yeniden dondurulur.

Ücretli koşudan önce: insan kontrolü; tam token sayımı engelinin giderilmesi;
güncel fiyat/erişim doğrulaması; bu manifest ve sınırlar için ayrı açık kullanıcı
onayı; canlı gönderim yolunun ayrıca kontrollü hazırlanması gerekir.
Bugünkü modülün `FakeTransport` kısıtı bir bayrakla kaldırılamaz.

`scoring.summarize` karar/hipotezi ayrı karşılaştırır; gerekçe, eksik bilgi,
uydurma olgu ve yanlış bulgular için gerçek insan puanı bekler. Eksik puanı
başarıya çevirmez. Baseline eşit başarı geçerlidir; gerekçe/eksik-bilgi alanları
baseline için N/A kalır. İlk kritik hata durma gerektirir. Yeni araç seçme veya
genel araştırma yeterliliği bu setten çıkarılamaz.

Önceki çevrimdışı doğrulama: iki hedefli dosyada **59 passed**.
V2 anlam düzeltmesinin hedefli test sonucu aşağıda ayrıca kaydedilir. Bunlar sahte
transport/yanıt testleridir; model doğruluğu veya gerçek token sayımı ölçülmedi.
Üretim dosyalarında değişiklik yapılmadı; kullanıcı dosyaları korundu.

V2 inceleme: Codex (AI); insan kontrolü hâlâ BEKLİYOR. Soru yalnız seçilmiş
nesne ve gözlenen erişim şüphesidir. Eksik teyit/yetki bilgisi otomatik UNRESOLVED
sebebi yapılmaz. Önceki beklentiler ve hash’ler manifest.previous_revision
içinde korunur. Girdi olguları ve üretim FindingGate değişmedi. V2 tarihinde 12
girdide altın UNRESOLVED kalmamıştı; bu tarihsel açık aşağıdaki set revizyonu
3 ile kullanıcı talebi doğrultusunda giderildi.

V2 son hedefli doğrulama: `test_strong_reference_95.py` +
`test_account_model_review_84.py`: **69 passed**. Girdi olgularının ve üretim
kodunun hash eşitliği, eski beklenti arşivinin eski SHA256 ile eşleşmesi ve
yeni değerlendirme mesajında tüm ilişkilerin taşınması kontrol edildi.
Bu testler AI anlam incelemesini insan kontrolüne dönüştürmez.

Set revizyonu 3: model çağrılarından önce yalnız tekrar eden 09/10 değiştirildi.
İkisinde de ayrı, doğrulanmış B ve B tekrarı seçilmiş A kaydını alır.
09’da kaynak erişim kuralını belirtmez; 10’da eşit yetkili iki ayrı kaynak
aynı durum için çelişir ve bir çözüm/öncelik verilmez. Bu iki gerçek politika
engeli REQUEST_DETAILS/UNRESOLVED gerektirir. Diğer beklentiler, system v2,
12 vaka, 14 çağrı ve $6,26 kullanım tavanı korunur. İnsan kontrolü BEKLİYOR.
V2’nin değiştirilmiş iki vaka/beklenti kaydı manifest.before_abstention_revision
içinde korunmuştur; yeni model çıktısı veya uzman onayı yoktur.

Set revizyonu 3 hedefli test: `test_strong_reference_95.py` — **55 passed**.
Sahte transport kullanıldı; ücretli/model çağrısı yapılmadı. İki politika
engeli, diğer girdi/beklenti kayıtlarının eşitliği ve sabit sınırlar doğrulandı.
