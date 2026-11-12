# Presentation99 — ilk A40 için kısa rehber

**Durum: kaynak temelli sığma kontrolü tamamlandı; gerçek koşu yapılmadı.**
Ollama0.35.0/llama.cpp b11081 için native31B render, metaspace genişlemesi ve
BOS/EOS dahil muhafazakâr üst sınır tüm12isteğe uygulanır. JSON şeması grammar
olarak ayrı işlenir. NATIVE_FIT.md kaynakları ve sınırları açıklar. A40'ta gerçek
sürüm/digest/native metadata ve60sboşresident/kaynak kabulü hâlâ gereklidir;
uyumsuzlukta gönderim yok. Bu hazırlık gerçek koşu veya kiralama yetkisi değildir.

1. **Mac'te paket ve offline kontrol:**
```
cd /Users/metehanguven/Desktop/bbai_project/docs/artifacts
shasum -a 256 -c NOVA_REMOTE_PRESENTATION_99.tar.gz.sha256
NOVA99_LOCAL="$HOME/Desktop/Nova99-result-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -m 700 "$NOVA99_LOCAL"
tar -xzf NOVA_REMOTE_PRESENTATION_99.tar.gz -C "$NOVA99_LOCAL"
cd "$NOVA99_LOCAL/nova-presentation-99"
python3 runner.py freeze "$NOVA99_LOCAL/fake-job" --mode fake
python3 runner.py detach "$NOVA99_LOCAL/fake-job"
```
Python>=3.11; stdlib yeterli, pip kurulumu yok. state.json COMPLETED_FAKE ve
RESULTS.tar.gz oluşumu yalnız sahte doğrulamadır. Üretim/remote98 değişmez.

2. **Gerçek koşu ayrıca onaylandıktan sonra:** Kullanıcı
bilgisayar başında, SUPERVISED_MANUAL; A40/48GBVRAM/50GBRAM, tekGPU,60GBcontainer,
network/persistentvolume yok; SSH22 dışında HTTP/Jupyter kapalı. Canlı fiyatı
panelde tekrar kontrol edin. Mevcut REMOTE_GPU_98_FIRST_RUN.md'nin yalnız ortam
kurulumu bölümlerindeki Ollama0.35.0/localhost/tekmodel/tekparalel ve paket
metadata kontrollerini kullanın; eski held-11 başlatma komutunu çalıştırmayın.
İndirilecek tek model/digest COMPARISON_PLAN.md'dekiyle aynı olmalı; değişirse durun.

3. **Bağlantı değişkenleri ve aktarım (ileride):** Yeni Mac terminalinde yerelde
PUBLIC_IP,EXTERNAL_SSH_PORT,SSH_USER ve gerçek Pod creation UTC bilgisini doldurun;
özel anahtarı veya credential'ı pakete/komuta yazmayın.
```
NOVA99_IP='PUBLIC_IP'
NOVA99_PORT='EXTERNAL_SSH_PORT'
NOVA99_USER='root'
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA99_PORT" /Users/metehanguven/Desktop/bbai_project/docs/artifacts/NOVA_REMOTE_PRESENTATION_99.tar.gz /Users/metehanguven/Desktop/bbai_project/docs/artifacts/NOVA_REMOTE_PRESENTATION_99.tar.gz.sha256 "$NOVA99_USER@$NOVA99_IP:/tmp/"
ssh -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -p "$NOVA99_PORT" "$NOVA99_USER@$NOVA99_IP"
```
Pod'da yeni bir paket dizinine çıkarın; yerel helper/provenance dışında özel repo,
hesap dosyası veya anahtar taşımayın. Daha önceki model metadata/probe kayıtlarını
ayrı saklayın. Aşağıdaki komutlar sığma/runtime/kaynak kabulü başarısızsa durur; ücret durdurmaz:
```
cd /tmp
sha256sum -c NOVA_REMOTE_PRESENTATION_99.tar.gz.sha256
mkdir -m 700 /workspace/nova99-package
tar -xzf NOVA_REMOTE_PRESENTATION_99.tar.gz -C /workspace/nova99-package
cd /workspace/nova99-package/nova-presentation-99
python3 runner.py resources
python3 runner.py freeze /workspace/nova99-job --mode SUPERVISED_MANUAL --rental-started-at POD_CREATED_UTC --operator-present
python3 runner.py detach /workspace/nova99-job
```
resources snapshot60s kabulü değildir; gerçek dalda mevcut60s boş resident,
host/cgroup minimum kapasite ve%20boşluk, GPU/swap korumaları yer alır.
Tek iş12çağrı; bağımsız bağlam,120s/çağrı ve1800s toplam. Yeniden başlatma mevcut
state'i reddeder; belirsiz çağrı tekrar gönderilmez.90dk creation'dan yerel sınır
Pod'u silmez veya ücreti durdurmaz. Stop/provider/sığma/integrity hatasında alternatif
model/ayar/otomatik retry yoktur.

4. **Sonuçları al ve Mac'te doğrula:** SSH'den çıkın; aynı Mac değişkenlerini koruyun.
```
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA99_PORT" "$NOVA99_USER@$NOVA99_IP:/workspace/nova99-job/RESULTS.tar.gz" "$NOVA99_LOCAL/RESULTS.tar.gz"
cd "$NOVA99_LOCAL/nova-presentation-99"
python3 - "$NOVA99_LOCAL" <<'PY'
from collect import verify
from pathlib import Path
import sys
p=Path(sys.argv[1]);print(verify(p/'RESULTS.tar.gz',p/'received'))
PY
```
Yeni received dizini, iç SHA envanteri, RECEIVED.json; complete=false olabilir.
Eksik çiftler başarı değildir. Çökmede Pod'da `python3 runner.py export /workspace/nova99-job`
çağrı yapmadan mevcut dosyaları paketler. Aktarım başarısızsa bilinen ham dosyaları
kurtarın; otomatik tekrar koşusu yok. Kontrol/inceleme için Pod'u açık bekletmeyin.

5. **Panelden sil:** Sonuçları aldıktan sonra Pods→ilgili Pod→gerekiyorsa Stop→
Terminate/Delete→onay→yenile. Stop container diskini kaybettirebilir; önce aktarın.
Stop, worker çıkışı veya unload fatura duruşunun kanıtı değildir. Pod yokluğu ve
Billing/spend rate kontrolünü kaydedin. Doğrulanamazsa “KAPANMA DOĞRULANAMADI —
ÜCRET SÜREBİLİR” deyin. Bu paket otomatik silme sağlamaz. Mac'te tüm ham cevapları,
teknik/karar/hipotez/gerekçe/çekimserlik/uydurma gözlem değerlendirmelerini ayrı tutun;
AI yapımı altı geliştirme vakasının sonucu genel yeterlilik değildir.
