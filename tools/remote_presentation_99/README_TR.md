# Presentation99 taşınabilir karşılaştırma

Yalnız sentetik12çağrı, sabit C01-F,C01-T,C02-T,C02-F,C03-F,C03-T,
C04-T,C04-F,C05-F,C05-T,C06-T,C06-F; bağımsız iki mesajlı bağlam.
Gold grading/expectations.json içindedir; gönderim kodu okumaz.
Model/digest/ayarlar COMPARISON_PLAN.md ile sabittir. Semantik hata gate değildir;
şema hatası ayrıca kaydedilir, tamamlanmayan/provider/kaynak/bütünlük hatası durdurur.

remote98 runner/collect ve bağımlılıkları byte düzeyinde yeniden kullanılır;
remote98/üretim davranışları değişmez. Her çağrı önce kalıcı sayılır, sonra tek
kullanımlık dispatch dosyası fsync edilir. Restart/resume mevcut işi reddeder;
belirsiz çağrı yeniden gönderilmez. Kopyalanmış output dizinini yeni soy hattına
çevirerek global exactly-once garantisi yoktur; tek kanonik iş dizini korunmalı.

Native sığma: NATIVE_FIT.md/SOURCE_EVIDENCE.json ile kaynak temelli kontrol.
Ollama0.35.0 + llama.cpp b11081: gerçek31B iki-turlu render byte'ları,
ASCIIspace→3byte metaspace genişlemesi, en fazla1BOS+1EOS ve2048çıktırezervi.
Şema grammar yolundadır, prompt tokenlarına eklenmez. Tüm12istek freeze/validate/
worker'da denetlenir; keyfî1024pay veya operatör onayı yok. Sürüm/digest/tokenizer/
template/gizli geçmiş uyumsuzluğunda durulur. Kesin token sayımı değildir;
uzak binary bütünlüğünü ya da kaynak kabulünü kanıtlamaz. Gerçek A40 metadata/
60sresident/RAM/cgroup/GPU kabulü henüz ölçülmedi. Uzak hız Mac hızı değildir.

Çevrimdışı sahte doğrulama (yeni çıktı dizini; gerçek model yüklenmez):
```
python3 runner.py freeze /tmp/nova99-fake-job --mode fake
python3 runner.py detach /tmp/nova99-fake-job
cat /tmp/nova99-fake-job/state.json
```
COMPLETED_FAKE gerçek doğruluk veya kaynak kanıtı değildir. İş job.lock bırakılana
kadar sürer; bağlantıdan bağımsız süreç job.log'a yazar. Ham provider JSON/istek,
hash, sayaç, süre/tokenlar ve örnekler state.json/RESULTS.tar.gz içinde; her biten
cevap hemen kaydedilir. Çökmede export komutu mevcut bilinen dosyaları paketler,
yeni çağrı yapmaz. Tam çift sayısı teknik tamamlanmayı belirtir, başarı değildir.
Gerekçe/çekimserlik/uydurma gözlem incelemesi Mac'te ayrı yapılır; insan PENDING.

Gerçek koşu ayrıca onaylandıktan sonra:
- Mevcut ilk-A40 rehberindeki doğrudan SSH/public IP, yalnız22/TCP, Ollama0.35.0,
  localhost, tekmodel/tekparalel, exactdigest/Q4_0/nativegemma4 kontrolleri korunur.
- `python3 runner.py resources` salt okunur host/cgroup/GPU snapshot verir;
  snapshot60s kabulü değildir. Gerçek dal60s boş resident ve kaynak denetimi,
  min%20 boşluk/2048MiB GPU, swapout artışında duruşu kullanır.
- Gerçek mod için Pod oluşturma UTC saati ve açık operator-present zorunludur:
```
python3 runner.py freeze /workspace/nova99-job --mode SUPERVISED_MANUAL --rental-started-at POD_CREATED_UTC --operator-present
python3 runner.py detach /workspace/nova99-job
```
Sığma ve runtime kabulü başarısızsa gönderim engellenir.90dk yerel sınır Pod'u silmez,
ücreti durdurmaz; en fazla120s/çağrı ve1800s koşu. Kullanıcı süreçleri öldürülmez;
yalnız bu işin başlattığı worker ve yüklediği model temizlenir.

Mac'e aktarım (ileride; bağlantı değişkenlerini yerelde doldur):
```
scp -i ~/.ssh/nova_runpod -o IdentitiesOnly=yes -P "$NOVA99_PORT" "$NOVA99_USER@$NOVA99_IP:/workspace/nova99-job/RESULTS.tar.gz" "$NOVA99_LOCAL/RESULTS.tar.gz"
python3 - "$NOVA99_LOCAL" <<'PY'
import sys
from pathlib import Path
from collect import verify
p=Path(sys.argv[1]);print(verify(p/'RESULTS.tar.gz',p/'received'))
PY
```
Doğrulayıcı var olan received dizinini ezmez; tar envanteri/her dosya SHA256'sını
kontrol eder, RECEIVED.json yazar. Sonuçların partial olması saklanmalarını
engellemez; success diye raporlanmaz. Aktarım başarısızsa bilinen request/response/
plan/state/package dosyalarını kurtar; model tekrarını başlatma. İnceleme için
GPU açık bekletilmez. Kalıcı volume olmayan Pod silinince dosyalar kaybolabilir.

Panel Pods → seçili Pod → gerekiyorsa Stop → Terminate/Delete → onay → yenile.
Önce sonuçları al; Stop da container diskini kaybettirebilir. Stop tek başına
kapanış değildir. Pod'un yokluğu ve Billing/spend rate doğrulanmalı. Silinme
kanıtı yoksa KAPANMA DOĞRULANAMADI/ÜCRET SÜREBİLİR. Bu paket provider silmesini
otomatik yapmaz veya doğrulamaz. Eski otomatik silmeli remote98 modu hâlâ blokeli.
