# SQLite v16: sohbet geçmişi

Nova SQLite artık projeleri, konuşmaları, mesajları ve görev sonuçlarını ilişkili tablolarda tutar. localStorage geçmiş kaynağı değildir. Eski öneriler açıklama olarak kalır; proposal/onay/viewer sırları kaydedilmez ve tekrar yürütme düğmesi açılmaz. Bilinen kimlik bilgisi biçimleri mesaj ve sonuç yazılmadan redakte edilir; sırlar sohbet girdisi olarak kullanılmamalıdır.

## Yükseltme ve geri dönüş

v15 ve daha eski DB ilk açılışta otomatik, additive v16 yükseltmesi alır. SQLite backup API önce `DB_PATH.pre-v16.bak` oluşturur (WAL'deki commit'ler dahil, izin 0600). DDL ve sürüm damgası aynı transaction içindedir; daha yeni şema eski kod tarafından reddedilir. Mevcut oturumlar ve emergency dosyaları değişmez.

Geri dönmek gerekirse önce Nova ve onun backend'ini tamamen kapatın. Açık DB üzerinde geri dönüş yapmayın. Eski kodu kullanmadan önce:

```sh
python -m bugbounty_ai.persistence.chat_migration /explicit/path/nova.db --restore-pre-v16
```

Araç v16 verisini `DB_PATH.v16-rollback.bak` içine saklar ve orijinal pre-v16 kopyasını SQLite backup API ile geri yükler. v16 sonrası mesajlar eski uygulamada görünmez; rollback snapshot'ında korunur. Aynı isimli snapshot varsa araç durur. Backup dosyaları kullanıcı verisi içerir, Git dışında kalır. Testler yalnız disposable DB/control kullanır.
