# Join101 kısa kullanım — gelecekte ayrıca izin verilirse

Tek paket nova-join-101; Python>=3.11 stdlib. Bu hazırlık hiçbir model çalıştırmadı.
Claude156 ve eski Nova deneyleri pakete kopyalanmaz. Sadece yeni sentetik3vaka,
saf join/aday kodu, ayrı gold/rubrik ve gerekli doğrulanmış helper'lar bulunur.
Gelecekte canlı koşudan önce tamdigest/Ollama0.35.0, fiyat/disk/tek48GBGPU ve
host/container kapasitesini doğrulayın. Mevcut Qwen100 değerlendirmesinde ölçülen
kaynaklar yeni Pod için garanti değil. Host/cgroup20% boşluk/60sbaseline geçmeli.

1. Mac'te tek arşivin SHA256 sidecar'ını kontrol edin, yerel boş dizine açın.
   SSH/SCP HOST/PORT'u ve yolları yerelde doldurun; credential pakete konmaz:

```sh
shasum -a 256 -c NOVA_REMOTE_JOIN_101.tar.gz.sha256
scp -i ~/.ssh/nova_runpod -P PORT NOVA_REMOTE_JOIN_101.tar.gz root@HOST:/workspace/
ssh -i ~/.ssh/nova_runpod -p PORT root@HOST
cd /workspace
tar -xzf NOVA_REMOTE_JOIN_101.tar.gz
```

2. Ollama0.35.0 kurulumu ve yalnız onaylı modelin temini operatörün ayrı adımıdır;
   paket otomatik kurulum/pull/fallback yapmaz. Sürüm uyuşmuyorsa durun.
   Tek Ollama sunucusu, port11434 sadece localhost; HTTP/Jupyter dışarı açılmaz.
   Sunucuyu mevcutsa ikinci kez başlatmayın; yoksa gerekli sabit ortam:

```sh
nohup env OLLAMA_HOST=127.0.0.1:11434 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_KV_CACHE_TYPE=f16 OLLAMA_FLASH_ATTENTION=1 ollama serve > /workspace/ollama-join101.log 2>&1 < /dev/null &
python3 /workspace/nova-join-101/runner.py resources
```

Snapshot yeterli değil; gerçek60sbaseline run içinde. Kullanılabilir disk için
`df -h /workspace`, GPU için `nvidia-smi`, listener için `ss -ltn` salt okunur
kontrolleri yapın. Başka ağır iş/model olmamalı; kullanıcı süreçlerini kapatmayın.
Tag qwen3.6:35b-a3b-q4_K_M; gönderimden önce manifest digest07d352...8522,
Q4_K_M/tokenizer/native template/think/env veOllama0.35.0 kodda tam karşılaştırılır.
Ölçülemeyen koşulda durur; operator override yok.

3. Pod panelindeki gerçek oluşturma zamanını (kurulum bitişi değil) girin:

```sh
python3 /workspace/nova-join-101/runner.py freeze /workspace/join101-job --mode SUPERVISED_MANUAL --rental-started-at 'POD_CREATED_AT_UTC' --operator-present
python3 /workspace/nova-join-101/runner.py detach /workspace/join101-job
```

İkinci komut bağlantıdan bağımsız işçiyi başlatır; en çok12 çağrı. WAIT_REVIEW
beklemez, otomatik anlam onayı da vermez. Stop/restart/resume yok; belirsiz iş
yeniden gönderilmez. Durduysa yeni freeze ile tekrar başlatmayın.
90dk yerel son tarih Pod'u silmez/faturayı durdurmaz. Süre payı kısalırsa eksik
çiftlerle durabilir. keep_alive0, her çağrıda unload; soğuk yükleme300s içindedir.
`state.json` ve `job.log` durum içindir; inceleme için GPU'yu açık tutmayın.

4. Son durumda (COMPLETED veya STOPPED_*) RESULTS.tar.gz'yi Mac'te YENİ bir yere
alın. Beklenmedik process kesilmesinde önceki çağrıdan kalmış arşiv olabilir:
state.json ile çağrı sayısı/son durum uyumunu kontrol edin; tamamlandı varsaymayın.
Kontrolcü artık çalışmıyorsa yalnız `runner.py export JOB` ham kaydı yeniden
paketleyebilir; model göndermez. Aktarım ve doğrulama örneği:

```sh
scp -i ~/.ssh/nova_runpod -P PORT root@HOST:/workspace/join101-job/RESULTS.tar.gz ./join101-results.tar.gz
PYTHONPATH=/absolute/path/to/nova-join-101 python3 -c 'from collect import verify; print(verify("join101-results.tar.gz", "join101-received"))'
```

RECEIVED.json ve tüm iç hash'ler doğrulanmalı. Aktarım başarısızsa yalnız SCP
tekrar denenebilir; model retry yok. Son tarih yaklaşırsa Pod'u süresiz bekletmeyin;
Terminate container sonuçlarını silebilir, kayıp başarı olarak yazılmaz.

5. Runpod paneli → Pods → ilgili Pod → Terminate/Delete → onay; listeden
silinmesini ve Billing/spend'i kontrol edin. Stop veya SSH kapanışı yetmez.
Kapanış doğrulanamazsa UNVERIFIED bırakın. Yerel90dk, sağlayıcı silme garantisi değil.

6. GPU kapatıldıktan sonra Mac'te yalnız final content'i gold/rubriğe göre okuyun:

```sh
python3 /absolute/path/to/nova-join-101/score.py /absolute/path/to/join101-received > join101-label-score.json
```

İlk skor teknik/etiket ölçer; gerekçe PENDING. Ham çıktıları değiştirmeyin.
Her uygun yanıt için ayrı review-NN.json: request_sha256,response_sha256,reviewer,
human_expert_review="PENDING",reason_supported,evidence_supported,
missing_information_correct,unsupported_observation (son dört alan boolean).
Gerçek AI/insan incelemesinden sonra doldurun; otomatik PASS şablonu yok.
score.py tekrar çalışınca hash-bağlı gerekçe sonuçları ve eşlenmiş kazanım/kayıp/
eşitlik hesaplanır. Bu komutlar gönderim yetkisi vermez; yeni koşu başlatmaz.
İnceleme kayıtlarını arşive eklemek için `runner.py export RECEIVED_DIRECTORY`;
önceki ham arşivi koruyun. Ayrıntılar PLAN.md; gerçek çağrı başlamadan ayarlar
ve girdiler sabittir, sonuç gördükten sonra değiştirilemez.
