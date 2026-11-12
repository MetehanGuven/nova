# Qwen100 — yalnız iki sentetik kontrol, her aşamada tek çağrı

Bu hazırlık gerçek koşu değildir. Python >=3.11 standard library; pip/build yok.
Model qwen3.6:35b-a3b-q4_K_M, Ollama 0.35.0, tam digest SOURCE_EVIDENCE.md içinde.
Eski remote98, Referans95, Manuel96 ve presentation99 dosyaları değiştirilmez.
İlk aşama held-11; çevrimdışı hash-bağlı anlam onayı olmadan held-13 gönderilmez.
Her iki aşama bağımsız system/user bağlamıdır. Beklentiler grading/ altında;
istek/worker bunları okumaz. Bu bilinen teşhis seti genel yeterlilik değildir.

## Sabit sınırlar
- Toplam iki çağrı, her aşamada bir çağrı, 300 saniye/çağrı; retry yok.
- think=true, num_ctx=131072, num_predict=32768 (thinking+content toplamı).
- temperature=1.0, top_p=0.95, top_k=20, min_p=0.0, presence_penalty=1.5,
  repeat_penalty=1.0, frequency_penalty=0.0, seed=97, num_batch=256,
  draft_num_predict=0. Tek tekrar stokastik değişkenliği ölçmez.
- keep_alive=0: aşama sonunda yalnız bu model unload edilir ve yokluğu doğrulanır.
  Her yeni aşamada soğuk yükleme zamanı 300 saniyenin içindedir. Sıcak tutma yok.
- Host/cgroup en az %20 boşluk; GPU en az2048MiB boş; swapout artışı yok;
  swap kullanımı artışı en fazla256MiB. 60s başlangıç kabulü, boş resident liste.
- SUPERVISED_MANUAL: Pod oluşturma zamanından90dk. 60s baseline+300s çağrı+
  600s aktarım payı kalmadan başlanmaz. Kurulum/indirme için yaklaşık30–60dk,
  baseline1dk, çağrı en fazla5dk, aktarım10dk planlayın; indirme hızı garanti değil.
  Yerel sınır Pod'u SİLMEZ, ücreti DURDURMAZ. Kullanıcı gözetimi ve Terminate şart.

## Deploy öncesi
48GB VRAM tek NVIDIA GPU, en az50GB gerçekten kullanılabilir host/container RAM,
60GB boş container disk hedefleyin; 23.94GB model + Ollama + geçici alan gerekir.
Bunlar ölçüm değil kapasite hedefidir. Docker image/CUDA sürücüsü Ollama0.35.0
ile uyumlu olmalı; ss ve nvidia-smi bulunmalı. SSH22 dışında port açmayın;
HTTP/Jupyter kapalı, persistent/network volume gerekmiyor. Fiyatı canlı teklifte
kontrol edin. Model yükleme ve cihaz performansı bu fake testlerle doğrulanmaz.
64GB Mac için çalışma tahmini30–38GiB + OS/uygulamalar; GPU süresi Mac süresi değildir.
Eski CPU/host RAM ölçüsü container sınırı yerine geçmez; cgroup okunamıyorsa durur.

## Gelecekte izin verilen gerçek koşu (bu tur uygulanmadı)
1. Mac'te arşiv SHA256 sidecar'ı kontrol edin. Doğrudan SSH/SCP veya SSH alias
   kullanın; private key pakete girmez. Bağlantı örneği (değerleri yerelde doldurun):
   `scp -i ~/.ssh/nova_runpod -P PORT NOVA_REMOTE_QWEN_100.tar.gz root@HOST:/workspace/`
   `ssh -i ~/.ssh/nova_runpod -p PORT root@HOST`
   Paketi /workspace/nova-qwen-100 altına açın. Çıktıyı paket dışına yazın.
2. Önceden doğrulanmış Ollama0.35.0 binary kurulumu ayrı operatör adımıdır;
   bu paket kurulum veya pull yapmaz. Sürüm doğrulanamazsa durun. Yalnız izinli
   bu modeli operatör indirir. Önce Ollama sunucusunu aşağıdaki açık değerlerle (başka sunucu başlatmadan) çalıştırın:

```sh
nohup env OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_KV_CACHE_TYPE=f16 OLLAMA_FLASH_ATTENTION=1 ollama serve > /workspace/ollama-qwen.log 2>&1 < /dev/null &
```

   Sunucu hazır olduğunda `ollama pull qwen3.6:35b-a3b-q4_K_M`.
   /proc üzerinden yalnız bu altı public ayar doğrulanır; diğer ortam değerleri
   yazdırılmaz. Uyumsuzlukta sessiz varsayılan/fallback/sürüm değişikliği yok.
3. `python3 /workspace/nova-qwen-100/runner.py resources` salt okunur snapshot.
   Gerçek60s kabul run içinde yapılır. Boş resident liste, ağır başka iş olmaması,
   tam digest/quantization/native metadata ve localhost zorunludur.
4. Pod panelindeki **gerçek oluşturma zamanını** UTC ISO8601 olarak girin;
   kurulum bitişini başlangıç diye yazmayın. Plan iki tam isteği şimdiden dondurur:

```sh
python3 /workspace/nova-qwen-100/runner.py freeze /workspace/qwen100-job --mode SUPERVISED_MANUAL --rental-started-at 'POD_CREATED_AT_UTC' --operator-present
```

   İlk çağrıyı başlatan TEK komut (held-11, bağlantı kopsa da işçi devam eder):

```sh
python3 /workspace/nova-qwen-100/runner.py detach /workspace/qwen100-job
```

   state.json son durumu CHECKPOINT_PENDING_REVIEW veya STOPPED_* olunca
   RESULTS.tar.gz oluşur. thinking/content ayrı alanlarda ve ham yanıt dosyasında
   saklanır. State thinking için yalnız hash/uzunluk tutar; tam düşünce ham
   response.json içindedir (aktarımı büyütmek için metin kopyalanmaz). Şema yalnız content; length/TIMEOUT/EMPTY_FINAL/teknik hata ayrı.
   Ollama /api/ps boyutları ve GPU serbest belleği kaydedilir; katman yerleşim izi
   olmadığı için tam GPU/CPU offload yok iddiası yapılmaz. Ölçüm yoksa UNVERIFIED.
5. Sonucu Mac'e **yeni** bir yola alın ve iç dosya hash'lerini doğrulayın:

```sh
scp -i ~/.ssh/nova_runpod -P PORT root@HOST:/workspace/qwen100-job/RESULTS.tar.gz ./qwen100-first.tar.gz
PYTHONPATH=/absolute/path/to/nova-qwen-100 python3 -c 'from collect import verify; print(verify("qwen100-first.tar.gz", "qwen100-received"))'
```

   Komutları Mac'te paket DIŞINDA sonuç klasöründe çalıştırın; PYTHONPATH'i
   açılmış paketin gerçek yolu ile doldurun. Arşiv/çıktı paket içine yazılmaz.
   RECEIVED.json archive_sha256/state_sha256 ve bütün dosya hash'leri doğrulanır.
   Aktarım başarısızsa süre payı içinde tekrar **SCP** yapılabilir; model retry yok.
   Süre doluyorsa Pod'u açık bekletmeyin; Terminate sonrası container sonuçları
   kaybolabilir, bunu aktarım başarısı diye kaydetmeyin.
6. Runpod paneli → Pods → ilgili Pod → Terminate/Delete → onay. Listeden silinmesini
   ve Billing/spend bilgisini kontrol edin. Doğrulanmazsa kapanış UNVERIFIED'dır.
   Yalnız Stop veya SSH'yi kapatmak yeterli değildir. AI incelemesi için Pod'u tutmayın.

## Mac'te çevrimdışı inceleme ve ikinci aşama
Ham yanıtı düzeltmeyin. grading/gold.json ve rubric ile karar/hipotez, kanıtlar,
gerekçe/çekimserliği inceleyin. İnceleyen kişi/AI açıkça yazılır; insan uzman onayı
PENDING kalır. qwen100-received/review-00.json dosyasını gerçek inceleme ile oluşturun:
request_sha256, response_sha256, reviewer, human_expert_review="PENDING",
critical, reason_consistent, missing_information_correct, false_finding,
fabricated_observation (son beş alan boolean). Örnek otomatik PASS dosyası yok.

`python3 /path/nova-qwen-100/runner.py approve /path/qwen100-received`

Komut ağ kullanmaz; ham çıktıdan yeniden teknik kontrol, dondurulmuş etiketlerle
karşılaştırma ve review hash bağını doğrular. Yanlış/şüpheli cevap held-13'ü açmaz.
Başarılı onay yeni RESULTS.tar.gz üretir. Ancak yeni kiralama ayrıca izin gerektirir:
`runner.py resume APPROVED_RESULTS.tar.gz NEW_JOB --rental-started-at NEW_POD_UTC --operator-present`
ve sonra `runner.py detach NEW_JOB`. Yeni kiralamada sayaç1 olarak kalır; yalnız
held-13 gider. Onay olmadan tekrar run/detach ve belirsiz gönderim engellenir.
Aynı kiralamada onaylı checkpoint ile devam edilirse ilk90dk son tarihi korunur.
Tek canonical checkpoint zinciri kullanın: kopyaları eşzamanlı çalıştırmak veya
sıfırdan yeni freeze yapmak dağıtık global "exactly once" garantisinin dışındadır.
Bu paket operatöre karşı kriptografik yetkilendirme sistemi değildir.
