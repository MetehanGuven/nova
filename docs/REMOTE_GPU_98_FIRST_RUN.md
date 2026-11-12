# İlk A40 kiralaması — yalnız held-11, SUPERVISED_MANUAL

**Hazırlık rehberidir; bu komutlar henüz çalıştırılmadı. Pod'u kullanıcı daha sonra açacak.**
Kullanıcı teklifi: 1×NVIDIA A40/48GBVRAM/50GBRAM/9vCPU, On-Demand GPU$0.59 +
yaklaşık disk$0.008/saat;60GB container, persistent/network volume yok.
Image: `runpod/pytorch:1.4.0-cu1281-torch280-ubuntu2404`; yalnız22/TCP,
HTTP yok, Jupyter kapalı. Teklif toplamı yaklaşık$0.598/saat; vergi/kur hariç,
gerçek fatura veya maliyet garantisi değildir. Image uyumu henüz uzakta ölçülmedi.

**90dk Pod oluşturma saatinden başlayan yerel gönderim sınırıdır; Pod'u silmez,
ücreti durdurmaz.** Kurulum/indirme de bu zamanı tüketir. Paneli açık tut;
oluşturma+75dk için insan hatırlatıcısı koy,90dk'yı aşmadan Terminate et.
Aktarım veya inceleme beklemek için kirayı uzatma. Bir adım başarısızsa sonraki
kurulum/deney adımına geçme; mümkün olan kayıtları alıp7.adımda sil. Başka
model/ayar/image/driver seçme, deney retry yapma. Mevcut süreçleri kapatma.

Bu rehber Mac'e özel yollar içerir ve **taşınabilir arşive dahil değildir**.
Sadece arşiv/SHA yan dosyası ve kira başlangıç metni gönderilir; repo, private
key, hesap dosyası veya credential aktarılmaz. Private key içeriği okunmaz.
Arşiv SHA256: `973b884afa99792c48bc20cb45b05da9ab2514aba4ff115faf7c787d57d0c4f2`.

## 1. Mac — bağlantı bilgilerini doldur, paketi gönder, SSH aç

Aynı Mac terminalini6.adım için açık tut. Değerleri gelecekteki Pod'un Connect
sekmesindeki **SSH over exposed TCP** satırından ve oluşturma UTC kaydından al.
Basic `ssh.runpod.io` bağlantısı SCP için uygun değildir. API key gerekmez.

```sh
NOVA98_IP='POD_PUBLIC_IP'
NOVA98_PORT='POD_EXTERNAL_SSH_PORT'
NOVA98_USER='root'
NOVA98_POD_ID='POD_ID'
NOVA98_CREATED_UTC='POD_CREATED_AT_ISO8601_WITH_Z'
NOVA98_REPO='/Users/metehanguven/Desktop/bbai_project'
NOVA98_LOCAL="$HOME/Desktop/Nova98-first-$(date -u +%Y%m%dT%H%M%SZ)"
NOVA98_TARGET="${NOVA98_USER}@${NOVA98_IP}"
python3 - "$NOVA98_IP" "$NOVA98_PORT" "$NOVA98_CREATED_UTC" <<'PY'
import ipaddress,sys,datetime
ipaddress.ip_address(sys.argv[1]);assert 1<=int(sys.argv[2])<=65535
start=datetime.datetime.fromisoformat(sys.argv[3].replace('Z','+00:00'))
assert start.tzinfo and start<=datetime.datetime.now(datetime.timezone.utc)
PY
if [ "$?" -eq 0 ]; then
mkdir -m 700 "$NOVA98_LOCAL" &&
printf '%s\n' "$NOVA98_CREATED_UTC" > "$NOVA98_LOCAL/rental-start.txt" &&
(cd "$NOVA98_REPO/docs/artifacts" && shasum -a 256 -c NOVA_REMOTE_GEMMA_98.tar.gz.sha256) &&
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA98_PORT" "$NOVA98_REPO/docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz" "$NOVA98_REPO/docs/artifacts/NOVA_REMOTE_GEMMA_98.tar.gz.sha256" "$NOVA98_LOCAL/rental-start.txt" "${NOVA98_TARGET}:/tmp/" &&
ssh -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -p "$NOVA98_PORT" "$NOVA98_TARGET"
fi
```

İlk host-key onayını Connect/sağlayıcı bilgisiyle kontrol et; doğrulamayı kapatan
SSH bayrağı kullanma. Anahtar passphrase'i varsa SSH yerel isteminde girilir;
komuta yazılmaz.2–5.adımlar **Pod terminalinde**,6–7 **Mac'te** çalışır.

## 2. Pod — arşiv/kaynak ön kontrolü ve Ollama0.35.0 kurulumu

Aşağıdaki blok hata olursa kendi shell'inden çıkar; sonraki bloğa geçme.
Python>=3.11, x86_64 Linux, curl/tar/zstd/ss/nvidia-smi gerekir. Eksik araçta
veya GPU/driver uyumsuzluğunda dur; otomatik apt/driver/image değişikliği yok.
Kaynak probu Ollama'yı çağırmaz; daha model indirmeden cgroup görünürlüğünü sınar.

```sh
bash -se <<'SH'
set -o pipefail
[ "$(uname -s)" = Linux ]
[ "$(uname -m)" = x86_64 ]
python3 -c 'import sys; assert sys.version_info >= (3,11)'
for tool in curl tar zstd ss nvidia-smi timeout sha256sum; do command -v "$tool"; done
cd /tmp
sha256sum -c NOVA_REMOTE_GEMMA_98.tar.gz.sha256
mkdir /workspace/nova98-package /workspace/nova98-meta
cp /tmp/rental-start.txt /workspace/nova98-meta/rental-start.txt
tar -xzf /tmp/NOVA_REMOTE_GEMMA_98.tar.gz -C /workspace/nova98-package
cd /workspace/nova98-package/nova-remote-98
python3 runner.py resources > /workspace/nova98-meta/RESOURCE_BEFORE_INSTALL.json
nvidia-smi --query-gpu=name,memory.total,memory.free,driver_version --format=csv
df -h /workspace
ss -ltnH
python3 - <<'PY'
import subprocess
lines=subprocess.check_output(['ss','-ltnH'],text=True).splitlines()
assert not any(len(p:=s.split())>=4 and p[3].endswith(':11434') for s in lines), 'Existing Ollama listener: STOP, do not kill it'
PY
mkdir /workspace/nova98-ollama /workspace/nova98-models
curl --fail --show-error --location --retry 0 --max-time 600 'https://ollama.com/download/ollama-linux-amd64.tar.zst?version=0.35.0' -o /workspace/nova98-meta/ollama-0.35.0.tar.zst
sha256sum /workspace/nova98-meta/ollama-0.35.0.tar.zst > /workspace/nova98-meta/ollama-download.sha256
tar --zstd -xf /workspace/nova98-meta/ollama-0.35.0.tar.zst -C /workspace/nova98-ollama
/workspace/nova98-ollama/bin/ollama --version
python3 - <<'PY'
import os,subprocess
from pathlib import Path
meta=Path('/workspace/nova98-meta')
env=dict(os.environ,OLLAMA_HOST='127.0.0.1:11434',OLLAMA_MODELS='/workspace/nova98-models',
         OLLAMA_NUM_PARALLEL='1',OLLAMA_MAX_LOADED_MODELS='1',OLLAMA_NO_CLOUD='1')
with (meta/'ollama-serve.log').open('xb') as log:
    p=subprocess.Popen(['/workspace/nova98-ollama/bin/ollama','serve'],env=env,stdin=subprocess.DEVNULL,
                       stdout=log,stderr=log,start_new_session=True,close_fds=True)
(meta/'ollama-serve.pid').write_text(str(p.pid)+'\n')
PY
SH
```

Bu manuel kurulum global Ollama/systemd kurmaz veya mevcut kurulumu silmez.
İlk `--version`, server henüz yokken client uyarısı verebilir; asıl sürüm
kabulü aşağıdaki `/api/version == 0.35.0` kontrolüdür. İndirilen binary'nin
SHA'sı yerel kayıt içindir; bağımsız üretici imzası gibi sunulmaz.

## 3. Pod — sürümü doğrula, yalnız seçili paketi indir ve native biçimi kontrol et

Önce birkaç saniye server'ın açılmasını bekle. Bağlantı/sürüm hatasında pull'a
geçme; otomatik retry veya alternatif sürüm yok. Pull model generation yapmaz;
1200s timeout yalnız indirme istemcisini keser, Pod'u silmez.

```sh
bash -se <<'SH'
set -o pipefail
cd /workspace/nova98-package/nova-remote-98
python3 - <<'PY'
import runner
assert runner.local_api('/api/version')['version']=='0.35.0'
assert runner.local_api('/api/ps')['models']==[]
runner.check_loopback()
PY
OLLAMA_HOST=127.0.0.1:11434 timeout 1200 /workspace/nova98-ollama/bin/ollama pull gemma4:31b-it-qat
python3 - <<'PY'
import hashlib,json,re
from pathlib import Path
import runner
model=runner.MODEL;meta=Path('/workspace/nova98-meta')
rows=[m for m in runner.local_api('/api/tags')['models'] if m['name']==model]
assert len(rows)==1 and re.fullmatch('[0-9a-f]{64}',rows[0]['digest'])
raw=Path('/workspace/nova98-models/manifests/registry.ollama.ai/library/gemma4/31b-it-qat').read_bytes()
assert hashlib.sha256(raw).hexdigest()==rows[0]['digest']
manifest=json.loads(raw);config_digest=manifest['config']['digest']
assert re.fullmatch('sha256:[0-9a-f]{64}',config_digest)
config_raw=(Path('/workspace/nova98-models/blobs')/config_digest.replace(':','-')).read_bytes()
assert 'sha256:'+hashlib.sha256(config_raw).hexdigest()==config_digest
config=json.loads(config_raw);show=runner.local_api('/api/show',{'model':model})
assert show['details']['family']=='gemma4' and show['details']['quantization_level']=='Q4_0'
assert config['renderer']=='gemma4' and config['parser']=='gemma4'
assert config['model_family']=='gemma4' and config['file_type']=='Q4_0'
assert tuple(map(int,config['requires'].split('.'))) <= (0,35,0)
assert show['template'].strip()=='{{ .Prompt }}', 'Unexpected native template: STOP'
assert any(v is False for v in show.get('thinking',{}).get('values',[]))
assert 'Apache License' in show['license'] and runner.local_api('/api/ps')['models']==[]
record=dict(model=model,digest=rows[0]['digest'],inventory=rows,config=config,show=show,
            manifest_utf8=raw.decode(),config_utf8=config_raw.decode(),
            template_sha256=hashlib.sha256(show['template'].encode()).hexdigest(),
            native_roles='Ollama0.35.0 gemma4 renderer: separate system/user; native parser separates thinking/content',
            thinking=False,options=runner.OPTIONS,model_generation_performed=False)
(meta/'PACKAGE_PRECHECK.json').write_text(json.dumps(record,ensure_ascii=False,indent=2)+'\n')
(meta/'MODEL_DIGEST.txt').write_text(rows[0]['digest']+'\n')
print(json.dumps(dict(digest=rows[0]['digest'],quantization=show['details']['quantization_level'],renderer=config['renderer'],parser=config['parser'])))
PY
cd /workspace/nova98-meta
sha256sum PACKAGE_PRECHECK.json > PACKAGE_PRECHECK.json.sha256
SH
```

`{{ .Prompt }}` tek başına rollerin birleştirildiği anlamına gelmez: doğrulanan
native `gemma4` renderer system/user turn'lerini oluşturur. `think:false`,
content/thinking ayrımı ve dondurulmuş JSON şeması mevcut runner'da korunur.
Şablon/config/lisans/digest uyuşmazlığında düzeltme veya alternatif paket yok: dur.

## 4. Pod — son kaynak, disk ve port kontrolü

```sh
bash -se <<'SH'
cd /workspace/nova98-package/nova-remote-98
python3 runner.py resources > /workspace/nova98-meta/RESOURCE_BEFORE_RUN.json
python3 -m json.tool /workspace/nova98-meta/RESOURCE_BEFORE_RUN.json
nvidia-smi --query-gpu=name,memory.total,memory.free,driver_version --format=csv
df -h /workspace
ss -ltnH
python3 - <<'PY'
import runner
runner.check_loopback()
assert runner.local_api('/api/version')['version']=='0.35.0'
assert runner.local_api('/api/ps')['models']==[]
PY
SH
```

Tek A40 olmalı; gerçek host/cgroup kapasitesi50GB tahsisle uzlaşmalı.
`snapshot_acceptable=true`, `memory_guard_percent>=20`, boş GPU>=2048MiB;
limit/usage okunamıyorsa veya RAM tahsisi uzlaştırılamıyorsa dur. Disk doluysa
devam etme. Panelde22/TCP dışında yayımlanmış port ve Jupyter olmamalı;11434
yalnız127.0.0.1'de dinlemeli.64GB host RAM kod şartı değildir.

Bu snapshot **60s kabulünün yerine geçmez**.5.adımdaki runner model yüklemeden
60s aynı eşikleri, swap/swapout ve boş resident listesini kontrol eder.
Koşu sırasında da guard devam eder; yalnız deney modelini unload eder.

## 5. Pod — yalnız held-11'i detached başlat, aşama bitince Mac'e dön

Yeni klasör/plan şarttır. Aşağıdaki freeze başka model çağrısı yapmaz; yalnız
ayar/girdi sınırlarını kaydeder. Local deadline, kopyalanan gerçek Pod oluşturma
UTC saatine bağlıdır; şimdiye çekilmez. İkinci detach/approve/resume yok.

```sh
bash -se <<'SH'
cd /workspace/nova98-package/nova-remote-98
python3 - <<'PY'
from pathlib import Path
import runner
meta=Path('/workspace/nova98-meta')
runner.freeze('/workspace/nova98-job',runner.SUPERVISED,
              (meta/'MODEL_DIGEST.txt').read_text().strip(),
              (meta/'rental-start.txt').read_text().strip(),True)
PY
python3 runner.py detach /workspace/nova98-job --calls 1
python3 - <<'PY'
import fcntl,json,time
from pathlib import Path
job=Path('/workspace/nova98-job');end=time.monotonic()+210
while time.monotonic()<end:
    if (job/'RESULTS.tar.gz').exists():
        with (job/'job.lock').open('a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:pass
            else:
                state=json.loads((job/'state.json').read_text())
                assert state['model_calls']<=1
                print(json.dumps(dict(status=state['status'],calls=state['model_calls'],unload=state.get('unload'),error=state.get('error'))))
                break
    time.sleep(2)
else:raise SystemExit('Observer timeout: no retry. Inspect saved state/log, collect available records and terminate Pod.')
PY
SH
```

Runner'ın detached oturumu SSH/Codex kesilse de devam eder; gözlemci değildir.
Başarılı ham yanıt `CHECKPOINT_PENDING_REVIEW` ile kaydedilir; teknik/kaynak
hatasında da kayıt alınır. Etiket hatası duruşu anlam başarısı sayılmaz.
Sonuç/RESULTS arşivi hazır olduğunda Pod SSH terminalinde `exit` yazarak Mac'e dön.
Kopma/observer timeout durumunda **yeniden detach çalıştırma**; mevcut işi ve
kaydı kontrol et. Kaynak/provider kesintisi model doğruluğu olarak puanlanmaz.

## 6. Mac — sealed ham sonuçları al, bütünlüğü doğrula

1.adımdaki Mac terminalindeki değişkenleri kullan. Bu blok yalnız doğrudan SCP
ve yerel mevcut `collect.verify` kullanır; SSH config veya özel anahtar yazmaz.
Job kapanış arşivi yoksa başarı varsayma; mevcut state/request/response dosyalarını
ayrı bir RECOVERY klasörüne SCP ile al, deneyi tekrar başlatma ve Pod'u sil.

```sh
if [ ! -e "$NOVA98_LOCAL/RESULTS.tar.gz" ] && [ ! -e "$NOVA98_LOCAL/received" ]; then
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA98_PORT" "${NOVA98_TARGET}:/workspace/nova98-job/RESULTS.tar.gz" "$NOVA98_LOCAL/RESULTS.tar.gz" &&
cd "$NOVA98_REPO" &&
python3 - "$NOVA98_LOCAL" <<'PY'
import sys,json
from pathlib import Path
from tools.remote_gemma_98.collect import verify
base=Path(sys.argv[1]);receipt=verify(base/'RESULTS.tar.gz',base/'received')
assert receipt['verified_on_mac'] and receipt['verified_locally']
print(json.dumps(receipt,indent=2))
PY
else
  printf 'Mevcut kayıt korunuyor: yeni yerel hedef kullan.\n'
fi
if [ -f "$NOVA98_LOCAL/received/RECEIVED.json" ]; then
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA98_PORT" "${NOVA98_TARGET}:/workspace/nova98-meta/PACKAGE_PRECHECK.json" "${NOVA98_TARGET}:/workspace/nova98-meta/PACKAGE_PRECHECK.json.sha256" "$NOVA98_LOCAL/" &&
(cd "$NOVA98_LOCAL" && shasum -a 256 -c PACKAGE_PRECHECK.json.sha256)
fi
```

Arşiv alınamıyorsa, ilk kez oluşturulan kurtarma klasörüne yalnız bilinen
ham kayıtları al (eksik dosya hatası tüm dosyaların alındığı anlamına gelmez):

```sh
if mkdir -m 700 "$NOVA98_LOCAL/RECOVERY"; then
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA98_PORT" "${NOVA98_TARGET}:/workspace/nova98-job/plan.json" "${NOVA98_TARGET}:/workspace/nova98-job/state.json" "${NOVA98_TARGET}:/workspace/nova98-job/call-00.request.json" "${NOVA98_TARGET}:/workspace/nova98-job/call-00.response.json" "$NOVA98_LOCAL/RECOVERY/"
fi
```

Kurtarma kopyası doğrulanmış sealed sonuç/receipt değildir; durumunu ayrı yaz
ve Pod'u sil. Kritik karar veya checkpoint onayı üretme.

`complete=false` ilk kontrol için normaldir; receipt teknik hash bütünlüğüdür,
anlam onayı değildir. Bozulmuş aktarımı yeni yerel dosya/dizin adıyla tekrar
alabilirsin; model çağrısını tekrarlayamazsın. Mevcut sonucu overwrite etme.
Doğrulanmış ham sonuç alınır alınmaz7.adım; inceleme/AI değerlendirmesi/insan
kontrolü için Pod'u açık tutma. Alınamayan kayıt için VERİ AKTARILAMADI yaz;
silme süresini uzatma. Ek model metadata'sı alınamıyorsa da kirayı uzatma.

## 7. Mac/panel — Pod'u sil ve silinmeyi doğrula

Bu Mac’in mevcut PATH kontrolünde `runpodctl` bulunmadı. İlk kapanış için
aşağıdaki panel yolunu hazır tut; GPU açıkken CLI/credential kurulumu bekleme.
Önceden yetkilendirilmiş güncel CLI daha sonra hazırsa (bu rehber API key
istemez veya konfigüre etmez):

```sh
runpodctl pod delete "$NOVA98_POD_ID"
runpodctl pod get "$NOVA98_POD_ID"
runpodctl pod list --all
```

GET açıkça **Pod not found/404** demeli ve --all listesinde de kimlik olmamalı.
Varsayılan list yalnız çalışanları gösterebildiği için yeterli değildir.
401/403, ağ hatası, komut exit code'u veya `unload=CONFIRMED` silinme kanıtı değildir.
CLI yetkisi/kurulumu yoksa şimdi kurmak için GPU'yu bekletme: paneli kullan.

Panel yedeği: **Pods → ilgili Pod → gerekirse Stop → Terminate (çöp kutusu)
→ onayla → listeyi yenile → Pod'un yokluğunu ve Billing'i kontrol et.**
Stop container diskini silebilir; önemli kayıtları önce6.adımda al. Yalnız Stop
kalıcı kapanış değildir. Persistent/network volume seçilmediğinden ayrı volume
silme işi planlanmadı; panelde gerçekten eklenmediğini kontrol et.

REST kullanan mevcut yetkili istemci için gerçek işlem DELETE
`https://rest.runpod.io/v1/pods/POD_ID`, ardından GET aynı adres (404) ve liste
kontrolüdür. Header/parola/anahtar rehbere veya pakete gömülmez. Bu rehberde
sağlayıcıya çağrı yapan otomatik kapanma betiği yoktur.

Silme doğrulanamazsa **KAPANMA DOĞRULANAMADI — ÜCRET SÜREBİLİR** olarak bırak;
başarılı kapanış kaydı üretme. Kaynak silindikten sonra held-11 ham yanıtını
Mac'te incele. İlk sonuç onaylanmadan held-13 veya başka çağrı yoktur.

Resmî kaynaklar (18 Ekim2026):
- https://docs.runpod.io/pods/configuration/use-ssh
- https://docs.runpod.io/runpodctl/reference/runpodctl-pod
- https://docs.runpod.io/pods/manage-pods
- https://docs.ollama.com/linux
- https://raw.githubusercontent.com/ollama/ollama/v0.35.0/scripts/install.sh
- https://raw.githubusercontent.com/ollama/ollama/v0.35.0/model/renderers/gemma4.go
- https://raw.githubusercontent.com/ollama/ollama/v0.35.0/model/parsers/gemma4.go
