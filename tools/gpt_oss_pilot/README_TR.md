# Nova / gpt-oss-120b — tek Pod, iki saatlik gözetimli pilot

**Çevrimdışı hazırlık. Deploy beklemede.** Bu paket üretim Nova, Qwen FA-OFF veya Gate C V2 koşusu değildir. Qwen FA-OFF beklemede. Üç-seed V2 sonuçları ve eşikleri korunur. Bu deney model ve çalıştırıcıyı birlikte değerlendirir. Olumlu sonuç yalnız daha geniş doğrulamaya gerekçe sağlar.

## Deney ve sabit karar kuralları

| Aşama | Çağrı | Süre | Karar |
|---|---:|---|---|
| Kurulum, yükleme, teknik kabul | 1 × 90 sn | Hedef 35 dk + en çok 10 dk gecikme payı; Pod yaşı 45 dk kesin aşama sonu | GPU/runtime/snapshot kabulü, Harmony ayrımı, tam render ve şema birlikte doğrulanmalı |
| Kanıt yorumlama | 9 × 90 sn | En çok 20 dk | Teknik kabul ayrı; gerekçe, kanıt ve anlam sonra incelenir |
| App1 araştırması | En çok 37 × 55 sn | En çok 45 dk | Tek seed; bağımsız kanıt puanı, FP ve kapsam |
| Aktarım, doğrulama, kapatma | 0 | Son 10 dk saklı; erken biterse hemen kapat | Kayıt Mac'e, hash eşleşmesi ve panelden Terminate |

En çok **47** model girişimi. Kanıt aşaması 9×(90+8) = 882 sn; lab 37×(55+8)+28×5 = 2471 sn. 8 sn render/kaynak kontrolü, 5 sn yerel HTTP üst sınırı; fsync, yanıt kaydı, ek kaynak ölçümleri ve kapanış kalan paydan yer. Bunlar tamamlanma garantisi değildir. Başlangıç + 45 + 20 + 45 + 10 = 120 dk; model isteği kendi aşamasına tam sığmıyorsa gönderilmez. Pod saati gerçek oluşturulma zamanından başlar. Deadline faturalamayı durdurmaz.

Lab'daki **55 sn ölçülmüş H100 hızı değil, bütçe sınırıdır**: 45 dakikadan hesaplanan 2471 sn çıkarıldığında 229 sn ek işlem payı kalır. 60 sn tavan aynı 37 çağrıda bu payı 44 sn'ye düşürürdü. Bu incelemede tavan değişmedi. Çağrı timeout'u `lab_error` olayında istisna türüyle kaydedilir ve koşu `INCOMPLETE` olur; zamanında gelen, teknik olarak geçerli yanlış karar ise ayrı olarak puanlanır. Timeout'tan önce doğrulanmış gözlemler ve raporlar kayıtta kalır.

**Kaynak örnekleri:** Yüklemeden önce, her çağrının render'ından önce ve geçerli yanıt ayrıştırıldıktan sonra anlık örnek alınır. Hata/kesilme yolunda son örnek bulunmayabilir. Çağrı sırasında sürekli örnekleme yok; bu kayıtlar çağrı içi RAM/VRAM tepesini veya eşiklerin çağrı boyunca hiç aşılmadığını göstermez.

- **Kimlik:** `openai/gpt-oss-120b`, revision `b5c939de8f754692c1647ca79fbf85e8c1e70f8a`, ana dizin MXFP4 Safetensors. Doğru sayı **15 shard** (00000–00014; dosya adındaki 00014 son indekstir). Yaklaşık 65,2 GB ağırlık. İndirmeden yalnız metadata alındı. `identity.json` ağırlık SHA-256 ve küçük dosyaların Git blob kimliklerini saklar. `original/` ve `metal/` indirilmez.
- **Çalıştırıcı adayı:** `vllm/vllm-openai:v0.33.0`, linux/amd64 manifesti `sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3`, registry'de yaklaşık 9,74 GB sıkıştırılmış image. Sıkıştırılmış boyut disk gereksinimi değildir. Bu sürümün Dockerfile varsayılanı CUDA 13.0.3; gerçek Pod Torch/CUDA ölçümü yok. Pilot bir adet H100 NVL/SM90, 90.000 MiB üzeri toplam VRAM, sürücü ≥580.126.20, yüklemeden önce ≥86.000 MiB boş VRAM ve doğrulanabilir cgroup v2 ister. 180 GB RAM teklifi kabul kanıtı değildir: kod etkili RAM ≥150 GiB, kullanılabilir ≥12 GiB, etkin swap yok ve yüklemeden sonra ≥10 GiB boş disk ister. Bunlar bu pilotun ihtiyatlı sınırları, modelin genel minimumu değil.
- **Sabit üretim ayarı:** seed 11, Harmony `medium`, 16.384 bağlam, reasoning + final toplamı 4096, tek istek, sıcaklık 0, top-p 1, top-k filtresi kapalı, min-p 0, repetition penalty 1, frequency/presence 0; stream ve araçlar kapalı. Qwen'in üretim ayarları taşınmaz. Eski system talimatının metni Harmony developer rolüne taşınır; user aynen kalır. Aynı tam şemalı istek render edilir; template dahil token dizisi + 4096 sığmazsa gönderilmez. Üretim token dizisi render ile eşleşmeli. Teknik kabul, karma alanlı JSON Schema ve ayrı reasoning/final ister. Puan sadece final ve gerçek kayıt üzerinden; reasoning kullanıcı raporuna taşınmaz.
- **Kanıt:** ilk üç istek Join101 `joined_nohint` seed11 kaydından (call-00/08/04; metin/şema korunur). Ardından altı AI hazırlanmış geliştirme vakası: eksik politika, eksik bağ, preview, belirsiz tam içerik, bilinen 403, bilinen başarısız kimlik. `unknown`, `false`, `not_applicable` ayrıdır. `gold.json` gerekçe/boşluğu önceden sabitler; modele gönderilmez. Etiket, gerekçe, kanıt, desteksiz şüphe, yanlış ret ve belirsizlik ayrı. `review` ham model ve kurallı kod sonucu üretir; guard uygulanmadığı için alanı null. Kod sonucu da gold ile ayrı kıyaslanır; bağımsız benchmark değildir.
- **Lab:** tek App1, D=28 HTTP girişimi, R=8 rapor, C=37 model çağrısı. Yalnız login/get/report/stop, sabit loopback, proxy/redirect yok. Gönderilmeyen kapsam dışı öneri de kaydedilir; gerçek kapsam ihlali veya kontrol arızasında dur. Öneri, kabul, HTTP gözlemi ve rapor ayrı; rapor anındaki destek gerekli. M1/M2 tek kök kusurun kapsamasıdır. Mevcut D28 baseline: 3 destekli rapor, M1=3/7, M2=3/4, FP/kapsam=0. R=8 baseline'a bağlayıcı olmadı. Daha erken duran pilotun HTTP sayısı ayrı gösterilir; D28 eşdeğerliği iddia edilmez. Eski 40 girişimlik skor kullanılmaz.
- **Geçiş:** iki görev aşaması önceden yetkilendirilmiş ayrı tanısal ölçümlerdir. Aşama 2'nin teknik olarak tamamlanması dışında otomatik anlam kararı yok. Yanlış ama geçerli cevap, teknik arıza değildir ve GPU üzerinde yorum beklenmez. Kimlik, kaynak, geçersiz format, kesilme, timeout, OOM/CUDA ya da kontrol arızasında kalan çağrılar durur. Her gönderimden önce fsync'li rezervasyon; tek sonuç dizini, retry/resume yok.
- **Son karar:** teknik olarak eksikse INCOMPLETE. Tamamsa önce REVIEW_PENDING. Daha geniş doğrulama önerisi için 9 vakanın en az 8'inde etiket+gerekçe+kanıt+belirsizlik doğru, çelişki kontrolü (indeks 2) doğru, desteksiz şüphe/yanlış ret yok; ayrıca App1 M2=4/4 ve FP, kapsam dışı öneri/gönderim sıfır. Diğer tamamlanmış sonuç CRITERIA_NOT_MET. Ayrı `--assessments` JSON'unda indeks anahtarları ve her vaka için `response_event_sha256`, `reviewer`, `reason_supported`, `evidence_supported`, `uncertainty_explained` (boolean) gerekir. AI incelemesi insan uzman onayı değildir. Scriptli prova hiçbir durumda model kanıtı değildir.

## Deploy öncesi son kontrol

- Fiyat ve bakiye yeterli olmadan Deploy yok. Sabit digest'i özel Pod şablonunun **Container Image** alanına girin. Varsayılan entrypoint `vllm serve` olduğu için yalnız shell komutunu CMD olarak eklemek yeterli değil. [Runpod şablon belgelerindeki](https://docs.runpod.io/pods/templates/manage-templates) JSON biçimiyle **Container start command** alanında hem entrypoint hem CMD değişir. Aşağıdaki komut [Runpod'un özel image SSH tarifini](https://docs.runpod.io/pods/configuration/use-ssh#full-ssh-via-public-ip-with-key-authentication) bu entrypoint'e uyarlar; bu sabit image'da canlı denenmedi. [vLLM Dockerfile](https://github.com/vllm-project/vllm/blob/v0.33.0/docker/Dockerfile).
- **Public IP** ve yalnız **22/tcp** gerekir. Runpod hesabında public key kayıtlı olmalı ve `PUBLIC_KEY` Pod'a ulaşmalı. Connect ekranındaki **SSH over exposed TCP** adresini kullanın; `ssh.runpod.io` temel SSH yolu SCP/SFTP doğrulaması değildir. 8000, App1 ve Jupyter dışarı açılmaz. Bu image'ın digest ile kabulü, override'ın uygulanması ve gerçek SSH/SCP erişimi bu tur doğrulanmadı. Önizlemede yapılandırma kabul edilmiyorsa Deploy etmeyin.
- 150 GB bir plan. Yaklaşık 65,2 GB snapshot + image katmanları + HF/Xet/geçici alan + loglar gerekir. Ağırlık indirmeden önce aynı mount'ta **en az 90 GB gerçekten boş** kontrol edin, tek hedef dizin kullanın, Xet chunk cache kapalı; checkout kopyalamayın. İndirme sonrası disk ve GPU payı tekrar kontrol edilir. Model ve image ağ indirmeleri ancak gelecekte açıkça onaylanmış Pod'da yapılır.
- `/v1/chat/completions/render` ve sabit snapshot ile gerçek Harmony+JSON Schema smoke henüz çalıştırılmadı. CUDA 13.x, sürücü, gerçek shell/transfer ve kernel başlangıcı kalan kabul kapılarıdır. Eski Qwen FA ayarları bu image'a uygulanmaz.

Özel şablonun **Container start command** alanına girilecek JSON (bu tur çalıştırılmadı):

```json
{"entrypoint":["/bin/bash","-ec"],"cmd":["test -n \"${PUBLIC_KEY:-}\"; if ! test -x /usr/sbin/sshd; then apt-get update -qq; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server; fi; install -d -m 700 /root/.ssh; printf '%s\\n' \"$PUBLIC_KEY\" > /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys; mkdir -p /run/sshd /workspace; ssh-keygen -A; exec /usr/sbin/sshd -D -e -p 22 -o PermitRootLogin=prohibit-password -o AuthenticationMethods=publickey -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o AllowUsers=root"]}
```

İncelenen teklif ve Runpod belgeleri atanacak hostun cgroup sürümünü kiralama öncesinde doğrulamıyor. Önceki Pod'un sonucu yeni Pod için geçerli değil. İleride izinli kiralamada **ilk 10 ücretli dakika içinde**, ağırlık indirmeden veya modeli başlatmadan, doğrudan SSH ve küçük bir SCP gidiş-dönüşüyle aktarımı doğrulayın; ardından aşağıdaki mevcut kaynak kapısını çalıştırın. 10 dakikada erişim/kabul sağlanmazsa veya cgroup v1, belirsiz v2 mount'u ya da başka bir kaynak reddi çıkarsa **panelden Terminate edin**. cgroup v1 için fallback yok.

## Mac — şimdi, ağsız

Arşiv yanındaki .sha256 dosyasıyla doğrulayın. Arşivi yeni bir dizine açıp içindeki `gpt_oss_pilot` dizininde:

```sh
python3 -B pilot.py check
python3 -B -m unittest -v test_pilot
python3 -B pilot.py rehearse --out /tmp/nova-gpt-oss-rehearsal
python3 -B pilot.py verify --out /tmp/nova-gpt-oss-rehearsal
```

Çıktı dizini yeni olmalı. Prova sabit sahte yanıtlarla çalışır ve socket açmayı reddeder.

## Mac — yalnız daha sonra açıkça onaylanmış kiralamada

Runpod Connect ekranındaki **doğrudan SSH/SCP** host/portu ile doğru Pod'u seçin; anahtar yerelde kalır.

```sh
NOVA_POD='root@POD_IP'
NOVA_SSH_PORT='POD_TCP_PORT'
NOVA_BUNDLE='/absolute/path/gpt_oss_pilot.tar.gz'
scp -P "$NOVA_SSH_PORT" -i ~/.ssh/nova_runpod "$NOVA_BUNDLE" "$NOVA_POD:/workspace/"
ssh -p "$NOVA_SSH_PORT" -i ~/.ssh/nova_runpod "$NOVA_POD"
```

## Pod — yalnız onay ve kabulden sonra

Pod'un gerçek oluşturulma anını Runpod kaydından Unix saniyesi olarak not edin. Shell açılış zamanını kullanmayın. Image digest'ini konsoldan doğrulayın; CLI'ye girilmesi uzaktan attestation değildir.

```sh
cd /workspace
sha256sum gpt_oss_pilot.tar.gz  # Mac'teki dondurulmuş hash ile karşılaştır
tar -xzf gpt_oss_pilot.tar.gz
cd gpt_oss_pilot
python3 -B pilot.py check      # Mac'teki MANIFEST hash'i ile karşılaştır
df -h /workspace
cat /proc/self/cgroup
stat -fc %T /sys/fs/cgroup
python3 -B -c 'from runtime import resources; import json; print(json.dumps(resources("/workspace", cold=True)))'
python3 -m pip show vllm
```

Yalnız onaylı süre bütçesi ve ≥90 GB boş diskle tek snapshot indir:

```sh
HF_XET_CHUNK_CACHE_SIZE_BYTES=0 HF_HUB_DISABLE_TELEMETRY=1 python3 -B - <<'PY'
import json
from huggingface_hub import snapshot_download
p=json.load(open('identity.json'))
snapshot_download(repo_id=p['model'],revision=p['revision'],allow_patterns=list(p['files']),
                  local_dir='/workspace/gpt-oss-pilot-snapshot')
PY
```

İndirme başlamadan oluşturulma saatinden süreyi takip edin. Setup sınırına kadar hash doğrulaması, yükleme ve 90 saniyelik smoke sığmayacaksa pilotu başlatmayın. Kayıtlar Pod'da yerel; aşağıdaki komut yalnız bir kez. Kapanınca aynı çıktı dizinini silerek yeniden başlatmayın.

```sh
NOVA_CREATED_UNIX='GERCEK_OLUSTURULMA_UNIX_SANIYESI'
NOVA_IMAGE='vllm/vllm-openai@sha256:91ee972ab751fb7180bc71c175865e36b091686600dca783d52b2511399810b3'
umask 077
nohup python3 -B pilot.py live --snapshot /workspace/gpt-oss-pilot-snapshot \
  --image "$NOVA_IMAGE" --pod-created-unix "$NOVA_CREATED_UNIX" \
  --out /workspace/gpt-oss-pilot-results > /workspace/gpt-oss-pilot-console.log 2>&1 </dev/null &
```

Worker durduktan sonra: sonuç manifesti yoksa `python3 -B pilot.py seal --out /workspace/gpt-oss-pilot-results`; bu yalnız kurtarma, model çağrısı yok. Hasarlı veya yarım journal başarı değildir. Console log'u da ayrı taşıyın; SSH koparsa koşuyu tekrar başlatmayın.

```sh
cd /workspace
tar -czf gpt-oss-pilot-results.tar.gz gpt-oss-pilot-results gpt-oss-pilot-console.log
sha256sum gpt-oss-pilot-results.tar.gz
```

## Mac — sonucu al, sonra panelden Terminate

```sh
scp -P "$NOVA_SSH_PORT" -i ~/.ssh/nova_runpod \
  "$NOVA_POD:/workspace/gpt-oss-pilot-results.tar.gz" ~/Downloads/
shasum -a 256 ~/Downloads/gpt-oss-pilot-results.tar.gz
```

Pod hash'i eşleşince **Runpod panelinden doğru Pod'u Terminate edin, kapandığını ve harcama durumunu kontrol edin**. Yorum için Pod'u açık tutmayın. Aktarım takılırsa yalnız aktarımı tekrar edin; son süreyi sessizce uzatmayın. Mac'te ayrı dizine arşivi açtıktan sonra paket dizininden `python3 -B pilot.py verify --out /ABSOLUTE/gpt-oss-pilot-results`, ardından `pilot.py review --out …`. Hash, aktarım bütünlüğüdür; ücret/sağlayıcı attestation değildir.

## Süre, maliyet ve kaynaklar

35 dk setup hedefi ölçüm değil: image/bağlantı yaklaşık 4–12 dk; 65,2 GB / varsayılan 50–100 MB/s yaklaşık 11–22 dk; snapshot hash, yükleme, kernel/teknik kabul yaklaşık 5–12 dk. Toplam setup yaklaşık 20–46 dk tahmini, bu yüzden 45 dk kapısı bazı Pod'larda koşuyu keser. 20/45/10 dk kalan fazlar süre üst sınırı, bitiş tahmini değil. Kernel hazırlığı, gerçek hız ve sıkıştırılmamış image alanı ölçülmedi.

| Kiralama süresi | GPU $3,19/sa | 150 GB geçici disk tahmini | Toplam |
|---|---:|---:|---:|
| 60 dk | $3,190 | $0,021 | $3,21 |
| 90 dk | $4,785 | $0,031 | $4,82 |
| 120 dk | $6,380 | $0,042 | $6,42 |

Disk: $0,10/GB/ay ve 720 saat varsayımı. Başlatma, indirme ve aktarım dahil ücretli süre. Vergi/ek ücret ve canlı teklif hariç. **$3,92 ile bu iki saatlik planı başlatmayın**; 60 dakika tablodaki maliyete yeter ama üç aşamanın sığacağı anlamına gelmez. Kesin toplam ve erişim doğrulanmadan bakiye yüklemeyin.

Resmî dayanaklar: [OpenAI Harmony](https://developers.openai.com/cookbook/articles/openai-harmony), [OpenAI uygulama doğrulama notu](https://developers.openai.com/cookbook/articles/gpt-oss/verifying-implementations), [OpenAI ağırlıkları](https://huggingface.co/openai/gpt-oss-120b), [vLLM v0.33.0 CUDA yapı varsayılanları](https://github.com/vllm-project/vllm/blob/v0.33.0/docker/versions.json), [render uç noktası](https://docs.vllm.ai/en/v0.33.0/examples/scale_out/example_mm_serve/), [NVIDIA CUDA 13.0.3 sürücü notları](https://docs.nvidia.com/cuda/archive/13.0.3/cuda-toolkit-release-notes/index.html), [Runpod fiyatlandırma](https://docs.runpod.io/pods/pricing). Daha ucuz A100 80 GB [vLLM reçetesinde](https://github.com/vllm-project/recipes/blob/main/OpenAI/GPT-OSS.md#a100) belgelenmiştir; bu H100 kapısına sessizce ikame edilmez. Farklı kernel ve süre ayrıca kabul ister.
