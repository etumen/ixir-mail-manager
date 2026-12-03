# Kurulum

Ixir Mail Manager, Linux amd64 ve arm64 üzerinde bağımsız çalışır. Mailcow ve Cloudflare'a HTTPS API üzerinden bağlanır ve kendi SQLite veritabanını kullanır. Mailcow HTTPS uç noktasına, Cloudflare API'ye, DNS çözümleyicisine ve SMTP gönderim portuna erişim gerekir. Mailcow dizinine veya Docker soketine erişim gerekmez.

## Linux binary ve systemd

1. GitHub Releases üzerinden mimarinize uygun arşivi ve `SHA256SUMS` dosyasını indirin. Arşivi `sha256sum --ignore-missing -c SHA256SUMS` ile doğrulayın. Arşivden çıkan binary'yi 0755 izinleriyle `/usr/local/bin/ixir-mail-manager` konumuna kurun.
2. Root sahipliğinde ve 0700 izinli `/etc/ixir-mail-manager` dizinini oluşturun. 0600 izinli `admin-password` dosyasına en az 16 baytlık benzersiz bir parola yazın. Şifreleme anahtarını `sudo sh -c 'umask 077; openssl rand -base64 32 > /etc/ixir-mail-manager/encryption-key'` komutuyla üretin. Anahtarı güvenli saklayın. Uygulama, saklanan ayarları bu anahtarla açar.
3. `/etc/ixir-mail-manager/environment` dosyasına `IXIR_ADMIN_USER=admin` ve `IXIR_ALLOW_WRITES=0` satırlarını ekleyin. [systemd birimini](../deploy/ixir-mail-manager.service) `/etc/systemd/system` altına kurun. `sudo systemctl daemon-reload` ve `sudo systemctl enable --now ixir-mail-manager` komutlarını çalıştırın.
4. [nginx örneğiyle](../deploy/nginx.conf) HTTPS ters proxy kurun. Hedef alan adı için `mailmanager.example.org` ve ona ait geçerli bir sertifika kullanın. Bu sanal sunucuyu `127.0.0.1:8080` adresine yönlendirin ve dış Host başlığını aktarın. Port doluysa servis ve proxy portunu birlikte değiştirin. `GET /healthz`, uygulamanın SQLite bağlantısını kontrol eder.
5. Oturum açıp Ayarlar'da Mailcow HTTPS adresini, SMTP/MX sunucu adını ve API bilgilerini girin. Başlangıçta salt okunur Mailcow anahtarı ve gerekli Cloudflare zone'larıyla sınırlı Zone Read ve DNS Read tokenı kullanın. Mailcow anahtarına uygulamanın kaynak IP adresini tanımlayın. Canlı değişiklik onayından sonra Mailcow Read/Write anahtarını ve Cloudflare DNS Write yetkisini tanımlayın, `IXIR_ALLOW_WRITES=1` ayarını uygulayın ve servisi yeniden başlatın.

Yönetici çerezi varsayılan olarak Secure, HttpOnly ve SameSite Strict özelliklerini taşır. Yerel HTTP testi için `IXIR_LOCAL_HTTP=1` ve açık bir loopback `IXIR_LISTEN` adresi kullanın. API anahtarları SQLite'ta AES-256-GCM ile şifrelenir. Posta ve SMTP şifreleri ilgili servise aktarılır, ayarlara ve denetim kayıtlarına yazılmaz. Servis yeniden başladığında yeniden oturum açılır. Veritabanını ve şifreleme anahtarını ayrı, erişimi sınırlı konumlarda saklayın. Tutarlı SQLite kopyası için dosyayı servis durduğunda kopyalayın veya SQLite'ın çevrimiçi yedekleme mekanizmasını kullanın.

## Docker

`docker buildx build --platform linux/amd64 --load -t ixir-mail-manager:v0.9.1 .` komutuyla derleyin. ARM sunucusu için `linux/arm64` seçin. UID 65532'nin yazabildiği bir dizini `/data` konumuna bağlayın. Yönetici parolası ve şifreleme anahtarını aynı UID'nin okuyabileceği salt okunur dosyalar olarak bağlayın. Konteyner içindeki yolları `IXIR_ADMIN_PASSWORD_FILE` ve `IXIR_ENCRYPTION_KEY_FILE` ile tanımlayın. Uygulama portunu örneğin `-p 127.0.0.1:8080:8080` ile loopback'e açın. HTTPS'i ters proxy'de sonlandırın. Çalışma imajı binary ve CA sertifikalarını içerir.

## İlk kullanım

1. Yazma izni onaylandıktan sonra Alan Adları ekranında `example.org` alan adını ekleyin. Mailcow sınırlarını ve kotaları doğrulayın. Alan adı oluşturulurken 2048 bit DKIM istenir ve SOGo yeniden başlatma bayrağı kapalı kalır. Mevcut bir alan adında DKIM eksikse ayrı DKIM formunu kullanın.
2. Cloudflare DNS önizlemesini açın. Zone, MX adresi, SPF politikası, DKIM seçicisi ve DMARC politikasını kontrol edin. Eşleşen kayıtlar korunur. Tek bir farklı kayıt onayla güncellenebilir. Birden fazla aday kayıt veya CNAME varsa uygulama işlemi durdurur. Başka servisler alan adı adına posta gönderiyorsa önerilen `v=spf1 mx -all` değerini onaydan önce değerlendirin. Cloudflare kabulünden sonra DNS yayılımını Genel Bakış ekranından doğrulayın.
3. Posta Hesapları ekranında `noreply@example.org` hesabını açın veya mevcut hesabın ayarlarını doğrulayın. Hesap etkin olmalı, Mailcow `app_passwds` ACL'si ve SMTP erişimi açık olmalıdır. SMTP Yönetimi üzerinden yalnızca SMTP için geçerli bir uygulama şifresi oluşturun.
4. TLS kontrolü yapın ve onaylı bir alıcıya test e-postası gönderin. Uygulamanın gizli ayarlarına `mail.example.org`, port `587`, zorunlu STARTTLS, kullanıcı ve gönderici olarak `noreply@example.org` ve uygulama şifresini girin. Örtük TLS için 465 portu kullanılabilir. SMTP kabulüne ek olarak alıcı kutusunda teslimatı doğrulayın.

Canlı kullanım öncesinde kurulu Mailcow sürümünün `/api` sözleşmesini doğrulayın. Yönlendirme, alias başına virgülle ayrılmış hedefler üzerinden yapılır. Kuyruk, spam ve karantina ekranları izleme amaçlıdır. Uzak servis çağrısı zaman aşımına uğrarsa yeniden denemeden önce işlemin sonucunu servis üzerinden doğrulayın.
