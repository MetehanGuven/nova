# Join101 — dondurulmuş dar geliştirme karşılaştırması

21 Ekim 2026. Hazırlık çevrimdışı; gerçek çağrı sayısı sıfır. Bu tek paket,
CLAUDE_EVAL_AUDIT önerisindeki 6vaka×2kol×1seed yerine kullanıcının istediği
3vaka×2kol×2seed tasarımını uygular. Politika kapsamı daralır (eksik politika,
negatif/noisy aileler canlı sete alınmaz); eşlenmiş ikinci seed eklenir.
İki tekrar güvenilir varyans tahmini değildir. Eski Claude156 veya Qwen100
çıktıları bu deneyin kolu değil; eksik digest/runtime/seed geriye doldurulmaz.
Eski50/52 (%96.15) modelin tek başına başarısı veya genel yeterlilik değildir.

## Tek soru ve önceden seçim
Açık, aynı kaynaklara dayalı identity-object join zaten varken, deterministik
aday listesi doğru politika/çekimserlik kararına ek yarar sağlıyor mu?
Bu iki kol, join'in flat'e göre etkisini ayrıca ölçmez; ikisi de join içerir.
Join etkisini tek başına nedensel olarak ayırmak için üçüncü bir flat kol gerekir;
bu tur eklenmez ve eski başka ayarlı Claude flat koşusu onun yerine konmaz.

J01/J02/J03 kullanıcı tarafından istenen üç politika karşıtıdır; seçim model
çıktısına göre yapılmadı. Aynı R71/A/B/P1 gözlemi ve açık Q1/S1 ilişkisinde:
J01 kaynaklı owner-only yasak; J02 kaynaklı B izni; J03 aynı reader/object/time'a
uygulanan eşit yetkili yasak/izin, öncelik bilinmiyor. ID'ler nötr J01/J02/J03;
cevap kelimeleri ID'lere kodlanmadı. Kurallar kendi kaynağı/revizyonu/konumu ve
metniyle gözlemler arasında; metadata'da gold veya vaka açıklaması yok.
Üç vaka bütün eşleme sorunlarını, belirsizlikleri veya araştırma yeteneğini kapsamaz.

## Sözleşme ve müdahale
system.txt join101-explicit-relations-v1 adlı yeni, bu deneye özel sözleşmedir;
Qwen100 veya Claude system'iyle byte eşdeğeri olduğu iddia edilmez. Etiketler,
şüphe/teyit/yetki ayrımı, 160karakter ve 1–3kanit sınırı korunur. Qwen100'ün
strict JSON şeması helper'ından, vakadaki aynı orijinal ID envanteriyle üretilir.
İki kolda system, şema, evidence sırası, açıklama, kaynak/ilişki verileri aynı;
joined'da yalnız candidate_nonowner_reads alanı bulunur. Yokluğu boş liste değildir.

presentation.py sadece açık identity_object_link kayıtlarıyla join yapar:
- observed_request_session: eşleşen request/session ve profil kaynakta verilmiş olmalı.
- logical_profile_contract: açık kaynak cümlesi ve profil; yakalanmış istek/oturum
  gibi sunulmaz. Salt aynı profil/rol adı ilişki üretmez.
- Eksik, birden çok çözümlenmemiş veya çelişkili bağ unknown kalır; aday çıkarılmaz.
- observed false, unknown, not_applicable ayrı durumlar; bool(None) yok.
  Orijinal kayıtlar korunur; uygulanmayan kimlik/nesne alanı erişim reddi değildir.

Aday üretici politika, gold/rubrik okumaz; yalnız authenticated=true, özne≠owner,
seçili kayıt/owner eşleşmesi, record_present=true ve açık bağ koşullarını alır.
Her aday kimlik/nesne/link ID'lerini, bağ türünü ve türetilen olguları taşır.
Liste 'ihlal' değil non-owner read diye adlandırılır; politika kararını vermez.
Gold bağımsız sabit etiket+gerekçe dosyası olarak orijinal kaynaklardan AI tarafından
incelendi, aday fonksiyonundan üretilmedi. Aynı aday okuma üç vakada da vardır;
gold etiketleri politika nedeniyle farklıdır. Ortak görevdeki 'atfedilebilir
non-owner okuma' kavramı kaçınılmazdır; algoritmik gold döngüsü kaldırıldı,
aynı AI'nın veri/gold yazarı olması ve dar aile seçimi bağımsız uzman doğrulaması
sayılmaz. İnsan uzman PENDING. Gold manifest hash'ine bağlanır, modele gönderilmez.

Eksik/çelişkili politika yalnız ilgili erişim sınıflandırmasını engelliyorsa
UNRESOLVED olur. Bilinen nesne reddi politika bilinmese de dar okuma hipotezini
reddedebilir. Bu ayrım system/rubrikte açık; canlı üçlü yalnız pozitif okumayı kapsar.

## Sabit koşullar ve sıra
qwen3.6:35b-a3b-q4_K_M; manifest digest
07d35212591fc27746f0a317c975a6d68754fb38e9053d82e25f06057af28522.
Ollama0.35.0; think=true; context131072; thinking+final toplam çıktı32768.
Qwen100 seed dışındaki tüm ayarlar aynen: temperature1.0/top_p0.95/top_k20/
min_p0/presence_penalty1.5/repeat_penalty1/frequency_penalty0/num_batch256/
draft_num_predict0. stream=false,truncate=false,keep_alive0. Seed11 ve23.
Tek model/tek paralel istek. Her çağrı yalnız yeni system+user bağlamı; history yok.

N=joined_nohint, J=joined. Dondurulmuş sıra:
J01-N-11, J01-J-11; J02-J-23, J02-N-23; J03-N-11, J03-J-11;
J01-J-23, J01-N-23; J02-N-11, J02-J-11; J03-J-23, J03-N-23.
Her kol üç çiftte ilk; her vaka her kolda ve her seed'de bir kez. Her çift aynı seed.
İki kol farkı karşılaştırılır; sıfır fark ne iyileşme ne genel yeterlilik kanıtıdır.

Qwen100 native_fit.py byte-identical: native Qwen35 renderer/GPT2 byte-BPE
kaynak temelli üst sınırı +32768 rezervi her tam isteğe uygulanır. Kesin token
sayımı veya sunucunun gerçek render'ı değildir. Schema ayrı grammar;
thinking/content ham response'da ayrıdır, şema ve puan yalnız final content'ten.
Runtime0.35.0/tagdigest/tokenizer/template/thinking/env alanları canlıda
preflight ile doğrulanmadan gönderim yok. Gerçek server render/binary attestation
UNVERIFIED; CPU offload/tamGPU katman yerleşimi ölçülmedikçe UNVERIFIED.

## Duruş ve kayıt
En çok12 kalıcı rezervasyon,300s/çağrı,3600s toplam çağrı bütçesi. Fsynced state
ve exclusive dispatch/send dosyaları; başlamış veya belirsiz işi yeniden run/detach
etmek reddedilir. Bu paket durduktan sonra resume etmez; yeni freeze ile bütçeyi
sıfırlamak onaylanmış devam değildir. Dağıtık kopyalara karşı global yetkilendirme
sistemi değil, tek canonical iş dizini zorunlu. Retry/fallback/çıktı onarımı yok.

İstisna yalnız bu sentetik yürütmesiz deneyde: anlam hatası gönderim kapısı değil;
bütün normal tamamlanmış çıktılar (şema hataları dahil) kaydedilir. Teknik uygunluk
başarı diye otomatik sayılmaz. Kaynak/bütünlük/sığma/provider/time-out/length/boş
final engelinde dur. Eksik JSON'u normal stop ile bitirdiyse teknik çıktı hatası;
provider gövdesi veya yanıt bitişi eksikse non-scorable provider duruşu.
Eski Qwen100, remote98 ve üretim duruşları değiştirilmez.

Başlangıç en az60s, boş resident; Qwen100 host/cgroup/GPU/swap helper'ları aynı:
host/etkili/hiyerarşi %20 boşluk, GPU2048MiB boşluk, swapout artışı yok,
swap artışı en fazla256MiB. Ölçülemeyen cgroup kabul edilmez. Kullanıcı süreçleri
kapatılmaz. Yalnız gönderimi bu iş tarafından başlatılmış model unload edilir.
keep_alive0 ve her çağrı sonunda unload/yokluk kontrolü; sonraki çağrı soğuk.
Yükleme300s içine dahildir. Ağ erişimi yalnız loopback Ollama; hedef/araç yok.

Her request önceden hash'li; ham response hemen exclusive fsync. Per-call ölçüm
files atomic/fsync: kaynak zaman damgaları, /api/ps, runtime metadata. State sayacı,
seed, request/response/ölçüm hash'leri, süre, finish,usage; thinking hash/uzunluk ve
content. Her tamamlanmış çağrıdan ve güvenli duruştan sonra RESULTS.tar.gz yenilenir.
Collector yalnız measurements dosya adını ekler; path/size/envanter/hash kontrolleri
korunur. Ölçüm dosyaları ayrı olduğundan uzun kaynak serisi state boyutunu şişirmez.

## Bütçe ve kapatma
SUPERVISED_MANUAL, gerçek Pod creation+90dk. Bu yerel son tarih Pod'u SİLMEZ ve
faturayı DURDURMAZ. Planlama payları: kurulum/indirme14dk +baseline1dk +çağrılar
azami60dk +metadata/unload/diğer işlem5dk +aktarım/Terminate10dk =90dk.
Bu hız garantisi değil; kurulum veya soğuk yükleme uzun sürerse daha az çağrı biter.
Yeni çağrıdan önce en az300s+30s cleanup+600s aktarım kalmalı. Koşu sırasında da
cleanup/aktarım payı korunur. Model her çağrıda unload, sıcak tutma optimizasyonu yok.
Eski$0.598/saat yalnız varsayım:90dk=$0.897; canlı teklif, diğer ücretler ve vergi
ayrı, güncel fiyat/fatura/tamamlama garantisi değil. Başarısız aktarım PASS değildir.

## Sonuçların değiştireceği karar
Etiket, teknik uygunluk ve hash-bağlı çevrimdışı gerekçe/kanıt/eksik-bilgi incelemesi
ayrı. Desteksiz gözlem veya doğru etiket+yanlış gerekçe full_success değildir.
review yoksa PENDING; insan onayı otomatik yazılmaz. Overclaim, yanlış ret,
gereksiz çekimserlik, yanlışSTOP/REQUEST_DETAILS ayrı metriklerdir.
Tam case+seed çiftlerinde label ve full wins/losses/ties ayrı; eksikler başarı değil.
- Her iki kol tutarlı doğruysa aday listesi için bu üçlüde ek yarar gösterilmedi;
  daha az deterministik yardım içeren nohint, yeni ailelerde doğrulamaya aday olabilir.
- joined yalnız anlamlı/tutarlı gerekçelerle kazanırsa kazanç model tek başına değil,
  deterministik ön işlem yardımıdır. Aynı sorulara göre prompt ayarlama yapılmaz.
- Kazançla beraber overclaim, ters politika yorumu veya kayıp varsa üstünlük ilan
  edilmez. İkisi de başarısızsa bu temsil+model yolunda yeterli kanıt yoktur.
- Eksik/non-scorable çiftlerde sonuç ölçülemedi olarak ayrılır. Üç vaka geçse bile
  genel bug bounty/araç seçme/çok adımlı araştırma yeterliliği ileri sürülmez.
Her sonraki canlı aşama ayrıca karar/onay gerektirir; otomatik geniş deney yok.
