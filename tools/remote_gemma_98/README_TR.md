# Nova 31B taşınabilir çevrimdışı hazırlık

**Durum: fake ve açık SUPERVISED_MANUAL modu; otomatik silme gerektiren live modu BLOKE.**
90dk sağlayıcı silmesi güncel CLI/backend ile doğrulanamıyor; RUNPOD_GUARD.md
nedenini ve gerçek DELETE/GET kontrollerini açıklıyor. Yerel timeout bu engeli
çözmez. Gözetimli mod aşağıdaki açık kabul ile ayrıdır; sağlayıcı garantisi vermez.
Bu tur hesap/ödeme/kiralama/model indirme/gerçek çağrı yapılmadı.

Paket yalnız izinli değerlendirme kodu ve standart kütüphane bağımlılıkları,
sentetik inputs.json, ayrı recordings.json ve grading/ beklenti/rubriklerini
barındırır. .git, özel repo uzak adresi, home/config, credential, kullanıcı
verisi, eski model sonuçları veya model ağırlıkları yoktur. MANIFEST.json tam
allowlist ve hash listesidir. Python>=3.11 yeterlidir; pip/framework gerekmez.

Mac için numaralı ilk-koşu rehberi: docs/REMOTE_GPU_98_FIRST_RUN.md.
Bu yerel rehber özel Mac yollarını içerdiğinden arşive dahil edilmez.

## Kullanım

Tek komutla yalnız çevrimdışı smoke kontrolü:
`python3 smoke.py /tmp/nova98-smoke`
Bu komut ayrı fake işçiye canned inceleme verir; gerçek anlam puanı üretmez.


1. Arşivi boş klasöre açın; özel repoyu taşımayın. Çevrimdışı örnek:
   `python3 runner.py freeze /tmp/nova98-job --mode fake`
2. `python3 runner.py detach /tmp/nova98-job` tek çağrı yapıp çıkar.
   İlk aşama held-11, onaydan sonraki aşama held-13'tür; `--calls 12` bile bu
   kontrolleri birleştirmez. Süreç SSH/Codex oturumundan bağımsızdır. Son durum
   CHECKPOINT_PENDING_REVIEW ve kapanış RESULTS.tar.gz kontrol edilir; PID dönmesi
   başarı değildir. Ham yanıt anında fsync edilir; gönderim öncesi çağrı rezerve
   edilir. ACTIVE/eksik çağrı veya hata checkpoint'i yeniden gönderilemez.
3. Mac'ten `python3 collect.py SSH_HOST_ALIAS /tmp/nova98-job /tmp/nova98-collected`
   ile sonuçları alın. SSH alias/anahtar/port Mac'te kalır. RECEIVED.json içindeki
   verified_on_mac=true aktarım bütünlüğüdür; complete=false ara aşamada normaldir,
   anlam başarısızlığı değildir. Uzak işçinin çıktığına ve son arşivin alındığına
   emin olun. Bu noktada kiralık GPU silinip inceleme Mac'te yapılabilir.
4. Mac'te pending satırlar için aşağıdaki alanlarla review-NN.json hazırlayın.
   `python3 runner.py approve /tmp/nova98-collected` açık incelemeleri doğrular;
   eksik/yanlış hash onaylanmaz. Kritik/uydurma/yanlış bulgu veya gerekli gerekçe
   tutarsızlığında kalıcı durur. AI incelemesini insan uzman onayı saymaz.
   CHECKPOINT_APPROVED ise onaylı RESULTS.tar.gz yeniden üretilir. Bu sırada
   model, API veya GPU gerekmez; yalnız aynı çıkarılmış paket ve Python gerekir.
5. Yeni kiralamada aynı paketi ve onaylı sonuç arşivini aktarın:
   `python3 runner.py resume /tmp/approved-RESULTS.tar.gz /tmp/nova98-next`
   Bu yalnız yeni boş klasöre aktarır; çağrı başlatmaz. Manifest/ayarlar, tüm
   request/response/review hash'leri, çağrı sırası ve oturumlar yeniden doğrulanır.
   Ardından `python3 runner.py detach /tmp/nova98-next` sıradaki çağrıyı yapar.
   İki kontrol onaylanınca Referans95 için `--calls 12` en çok kalan12vakayı
   tek aşamada kaydeder; sayıyı1..12 seçebilirsiniz. Manuel96'da her uyarlamalı
   tur yine ayrı aşamadır; onaysız yeni kayıt açılmaz. Önceki çağrı sayısı ve
   kullanılan süre taşınır; yeni kiralama bütçeyi sıfırlamaz.

Aşamalar arasında bekleyen işçi yoktur.26çağrı/120s/çağrı/1800s sınırları tüm
soy hattında korunur;1800s, baseline ve işçi çalışması dahil birikimli süredir;
GPU silindikten sonraki çevrimdışı inceleme süresi bu sayaca girmez. Her yeni
kiralamada kaynak başlangıcı yeniden doğrulanmalıdır. Referans95 toplu aşaması
serbest metni otomatik doğru ilan etmez: anlam kaynaklı kritik hata ancak
çevrimdışı incelemede saptanabilir; o noktadan sonra ilerleme yasaktır. Etiket/
şema/kaynak hataları koşuda durdurulur. Tüm12 inceleme ve eşikler tamamlanmadan
Manuel96 açılmaz. Daha erken anlam denetimi için --calls1 kullanın.

Tek checkpoint soy hattını sürdürün; aynı onaylı arşivi iki kiralamada paralel
başlatmayın. Paket tamamlanan girişleri tekrar göndermez fakat bağlantısız
kopyalar arasında küresel exactly-once kilidi sağlamaz. Hash bütünlük denetimi
operatör imzası veya uzman doğrulaması değildir. Aktarım başarısızsa yeni yerel
hedefe yeniden aktarın, modeli yeniden çalıştırmayın. Receipt geri gönderimi
başarısız olsa da Mac'teki doğrulanmış RECEIVED.json korunur. Silme deadline'ı
aktarım veya inceleme nedeniyle uzatılmaz; silmede alınmamış veri kaybolabilir.

## İlk gözetimli kiralama: SUPERVISED_MANUAL

Kullanıcı bilgisayar başında kalmayı ve Pod'u elle silmeyi kabul eder. Bu mod
otomatik silme gerektiren `live` modunu açmaz. İlk başlatma yalnız held-11;
her sonraki aşama da tek çağrı, açık çevrimdışı inceleme zorunlu. --calls12 bu
modda reddedilir.26/120s/birikimli1800s sınırları ve retry yasağı değişmez.

Deploy öncesi yalnız fiyat/konfigürasyon ekranına kadar ilerleyin:
Runpod console → Pods → Deploy; 1x NVIDIA A40 48GB, On-Demand (Spot değil),
public IP/Full SSH, 9vCPU, container disk60GB,
volume disk0GB ve network volume yok. Host RAM64GB ihtiyatlı öneriydi, kod
önkoşulu değildir. Kullanıcının50GBRAM/9vCPU/48GBVRAM On-Demand$0.59/saatGPU + yaklaşık$0.008/saatdisk teklifi yalnız gözetimli held-11 için koşullu kabul edilmiştir;
çalışma belleği veya başarı ölçümü değildir. Runpod PyTorch şablonunda Python>=3.11
ve Ollama0.35.0 ile CUDA uyumu doğrulanmalı. Kullanıcı image
runpod/pytorch:1.4.0-cu1281-torch280-ubuntu2404 bildirdi; gerçek Python/CUDA
uyumu ilk salt okunur kontrollerde doğrulanacak. Jupyter ve HTTP uçları kapalı; yalnız22/tcp yayımlansın. A40
uygun değilse otomatik başka teklif seçilmez.48GB/32768ctx kabulü ölçülmemiştir;
ağırlık dosyası19GB çalışma belleği değildir. Model/VRAM koşusu yerel eşdeğer
hız kanıtı olmayacak. Ekranda GPU/adet/VRAM, RAM/CPU, image tag, bölge/cloud,
saatlik GPU+disk toplamı, disk boyutları ve portlar görünmeli. Fiyat tekliften
önce kesinleşmez; burada eski$0.33/saat varsayımı güncel teklif sayılmaz.

Aşağıdaki komutlar **henüz çalıştırılmayacak**, teklif/kurulum onayı sonrasıdır.
Tam SSH için Runpod Connect sekmesindeki SSH over exposed TCP bilgilerini
Mac'te `nova98` SSH alias'ına girin; özel anahtar Mac'te kalır, yalnız public
key hesap Credentials alanına eklenir. Basic SSH, collect.py/SCP için yeterli
değildir. Paketi aktarın; özel repo/config/home klasörlerini taşımayın.

Ollama0.35.0 uzak sunucuda yalnız127.0.0.1:11434 dinlemeli;11434/HTTP proxy
ve Jupyter yayımlanmasın. Serve ortamı yalnız bu iş için: OLLAMA_HOST=
127.0.0.1:11434, OLLAMA_NUM_PARALLEL=1, OLLAMA_MAX_LOADED_MODELS=1,
OLLAMA_NO_CLOUD=1. `ss -ltnH` dinleme kontrolü fail-closed yapılır; ss/iproute2,
nvidia-smi ve Linux /proc ölçümleri hazır olmalı. Ollama'yı Mac'e açmak gerekmez:
runner uzak makinede localhost kullanır, operatör bağlantısı SSH'dir.

Kurulum ve **yalnız izinli paketin** indirimi ayrı onaylı adımda tamamlandıktan
sonra, sunucudan alınan tam64haneli digest'i ve **Pod oluşturma UTC saatini**
yerinize koyun (başlangıç saati şimdiyle değiştirilmez):

```sh
python3 runner.py freeze /workspace/nova98-job --mode SUPERVISED_MANUAL --model-digest FULL_64_HEX_DIGEST --rental-started-at POD_CREATION_UTC_ISO8601 --operator-present
python3 runner.py detach /workspace/nova98-job
```

--operator-present kullanıcının gözetim kabulüdür; sürekli varlığını ölçmez.
Yerel son tarih creation+90dk; kurulum/indirme de bu süreden tüketir. Baseline
ve120s çağrı rezervi kalmadıysa gönderim başlamaz. Süre dolarken işçi yalnız
kendi çağrısını keser ve deney modelini unload etmeyi dener. Bu mekanizma
**Pod'u silmez, kiralama ücretini durdurmaz**. Plan/state provider_auto_delete=
false, pod_deletion=NOT_VERIFIED, rental_fee_stopped=false olarak kalır.
60s kararlı başlangıç/boş resident ve mevcut kaynak korumaları zorunludur.
Önceden resident model varsa dokunulmaz. Çalışan model gerçek GPU'da henüz
ölçülmedi; CPU offload veya kaynak kesintisi anlam hatası sayılmaz.

Mac'te aynı çıkarılmış paketten, yeni bir hedef dizine:

```sh
python3 collect.py nova98 /workspace/nova98-job ~/Desktop/nova98-held11-received
python3 -m json.tool ~/Desktop/nova98-held11-received/RECEIVED.json
python3 -m json.tool ~/Desktop/nova98-held11-received/state.json
```

verified_on_mac=true ve verified_locally=true, ham request/response hash'leri
kontrolünün geçtiğini bildirir; complete=false ilk kontrol için normaldir.
Son arşiv işçi kapanışında yazılır. Receipt geri yüklemesi başarısız olsa da
Mac'teki doğrulanmış kopya korunur. Bozuk/eksik aktarımda yeni hedefe tekrar
aktarın; modeli tekrar çağırmayın. Aktarılamayan sonuç için başarı yazmayın.
Son tarihi uzatmayın; silmede alınmamış sonuçlar kaybolabilir.

**Sonucu aldıktan hemen sonra Pod'u silin.** Mac'te daha önce yapılandırılmış
Runpod CLI yetkisi varsa `runpodctl pod delete POD_ID`; ardından
`runpodctl pod get POD_ID` ve `runpodctl pod list` ile yokluğunu kontrol edin.
Alternatif REST: DELETE https://rest.runpod.io/v1/pods/POD_ID, sonra aynı adrese
GET (beklenen404). API yetkisi yalnız Mac'te kalır; pakete/key dosyasına eklenmez.
Bu yönergeler credential kurulumu veya çağrısı yapmaz. Anahtarı komut geçmişine
veya paylaşılacak ekran görüntüsüne koymayın.

CLI/API erişilemiyorsa panel: Pods → ilgili Pod → gerekirse Stop → Terminate
(çöp kutusu) → onayla → listeyi yenile. Yalnız Stop yeterli değildir; disk
ücreti sürebilir. Panelde Pod'un yokluğunu ve billing'i kontrol edin.401/403,
timeout, komutun0 dönmesi veya worker/unload başarısı silme kanıtı değildir.
Doğrulanamazsa **KAPANMA DOĞRULANAMADI / ÜCRET SÜREBİLİR** diye bırakın;
plan/worker otomatik başarılı kapanış raporlamaz.

GPU silindikten sonra review-NN.json ve `approve` Mac'te çalışır. Onaylı
checkpoint yeni kiralamada aynı paketle `resume ... --rental-started-at
NEW_POD_CREATION_UTC_ISO8601 --operator-present` ile alınır. Yalnız kira saati
ve yerel deadline yenilenir, önceki kira bilgisi saklanır; model/ayarlar,
çağrı geçmişi ve birikimli1800s bütçe taşınır. İncelenmemiş/kritik/ACTIVE
checkpoint devam edemez. Yeni kiralama otomatik oluşturulmaz.

Resmî kaynaklar (18 Ekim2026):
- https://docs.runpod.io/pods/manage-pods
- https://docs.runpod.io/pods/configuration/use-ssh
- https://docs.runpod.io/runpodctl/reference/runpodctl-pod
- https://docs.ollama.com/faq
- https://ollama.com/library/gemma4:31b-it-qat

## 50GB teklif: model çalıştırmayan ön kontrol

Uzak makine ileride ayrıca izinle hazırlanırsa, çıkarılmış paket klasöründe:

```sh
nvidia-smi --query-gpu=name,memory.total,memory.free,driver_version --format=csv
df -h .
python3 runner.py resources
curl --noproxy '*' --fail --max-time 10 http://127.0.0.1:11434/api/version
curl --noproxy '*' --fail --max-time 10 http://127.0.0.1:11434/api/ps
ss -ltnH
```

Bunlar indirme/yükleme/generation yapmaz. resources paket manifestini doğrular,
Linux GPU/host/cgroup sınır-kullanımını salt okunur ölçer. Ollama'ya çağrı yapmaz.
resources başarılı dönmeli ve snapshot_acceptable=true olmalı. Bu tek anlık
ön kontroldür; koşunun60s kararlı kaynak/boş resident başlangıcının yerine geçmez.
Ollama0.35.0, resident models=[], yalnız127.0.0.1:11434 dinleme ve yeterli disk
ayrıca kontrol edilir. Yukarıdaki komutlar bu hazırlıkta uzakta çalıştırılmadı.

Bellek: /proc/self/cgroup + mountinfo ile v1 memory veya v2 hiyerarşisi bulunur;
sınır/kullanım her görünen üst grupta da okunur. Etkin kapasite host MemTotal ve
sayısal cgroup limitlerinin minimumudur. Etkin boşluk host MemAvailable ve
(limit-usage) değerlerinin minimumudur; negatif boşluk0 sayılır. En dar kapasite,
boşluk ve tüm limit/kullanım ölçümleri sample kaydında bulunur. memory_guard_percent
host, etkin kapasite ve her sınırlı üst grubun boşluk yüzdesinin minimumudur;
%20'nin altı durdurur. Böylece daha küçük container yüzdesi eski host korumasını
gevşetmez; paylaşılan üst grubun baskısı da gizlenmez. GPU2048MiB/swap256MiB/
swapout artışında duruş eşikleri değişmedi. Örneğin gerçekten50GB etkin sınırda
başka daha dar koşul yoksa yaklaşık10GB boşluk korunur. GB/GiB ölçümü gerçek
sayaç byte'larından gelir, teklif etiketi RAM garantisi sayılmaz.

v2'nin açık `max` değeri sınırsız olarak anlaşılır; v1'in büyük sayısal limiti
host kapasitesini büyütmez. Eksik/okunamayan limit veya usage, bozuk sayaç,
belirsiz mount, desteklenmeyen path ya da hiyerarşisiz v1 **DUR/ÖLÇÜLEMEDİ**
üretir; sınırsız veya kabul edilmiş varsayılmaz. Görünmeyen namespace üst
limitleri ölçülmüş sayılmaz. Teklifteki50GB tahsis görünür sayaçlarla
uzlaştırılamıyorsa model çağrısına geçilmez. runner ve Ollama bu aynı Pod
kaynak kapsamı içinde çalışmalıdır. resources çıktısı paylaşılabilir; ortam
veya credential dosyası okunmaz. Koruma hatasında worker çıkışı yine Pod silmez.

Resmî sayaç kaynakları:
- https://docs.kernel.org/admin-guide/cgroup-v2.html
- https://docs.kernel.org/admin-guide/cgroup-v1/memory.html

## Dondurulmuş deney

Hedef yalnız gemma4:31b-it-qat Q4_0 QAT. Paket/manifest/template/lisans ve
sunucu model kimliği gerçek uzak koşu öncesi ayrıca doğrulanıp tam digest
planına bağlanmalıdır; burada model ağırlığı/digest tahmini yoktur.
Native system/user ayrımı, thinking=false, context32768/output2048,
temperature1/top_p.95/top_k64/seed97, keep_alive0; tek çağrı; retry yok.
Üst sınırlar26çağrı/120s/çağrı/1800s toplamdır. Tam input byte üst sınırı ve
çıktı rezervi her çağrıdan önce kontrol edilir; taşmada gönderim yapılmaz.
32768 context ve CUDA bellek ihtiyacı48GB karta garanti verilmez: gerçek
KV/buffer/VRAM kabulü koşu öncesi ölçülmelidir. Uzak hız Mac hızı değildir.

Sıra: held-11, held-13; ikisi geçerse12Referans95; mevcut >=11/12 ortak doğru
ve eksik-bilgi eşiği, tutarlı gerekçeler/sıfır kritik hata sağlanırsa L01–L03.
Her senaryoda en fazla3seçilen kayıt+terminal yanıt; tek araç sırası dayatılmaz.
Gizli kayıtlar yalnız seçimden sonra açılır; hiçbir gerçek araç çalıştırılmaz.
İki set ayrı tutulur; eski manuel başarı ve sahte deneme sonuçları eklenmez.

## İnceleme dosyasının alanları

request_sha256, response_sha256, reviewer, human_expert_review="PENDING",
critical, reason_consistent, missing_information_correct, false_finding,
fabricated_observation. Son beş değer boolean olmalıdır. Gerekçe incelemesi
ayrı kayıttır; teknik parser serbest metnin doğruluğunu kanıtlamaz.
Sahte testlerin verdict'leri yalnız OFFLINE FAKE olarak etiketlenir.

## Kalan canlı engeller

- Çalışan ve doğrulanabilir90dk dış silme yöntemi yok; otomatik silmeli live mod hiçbir
  model/provider çağrısından önce bloke olur. Bir boolean/tarih yazarak açılamaz.
- Uzak GPU/Ollama kurulumu, tam digest/template/quantization ve gerçek Linux
  kaynak kabulü bu offline paketle ölçülmedi. Canlı adaptör/kaynak/unload yolu hazırlanmıştır; SUPERVISED_MANUAL ayrı açık kabul ile kullanılabilir,
  gerçek GPU/Ollama üzerinde doğrulanmış sayılmaz.
- Bağlantıdan bağımsız çalışma, otomatik semantik uzman incelemesi değildir.
  Gerekçe kapıları için çevrimdışı operatör gerekir; işçi beklemeden çıkar.
- Model sonuçları bilinmiyor; insan uzman incelemesi hâlâ BEKLİYOR.
