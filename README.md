# VIONTRIX — viontrix.com

Website and admin panel of VIONTRIX Business Solutions.

- `index.html` — the whole site (single page app).
- `api/index.php` — content database and admin sign-in (PHP + MySQL on Hostinger).
- Secrets (database password, setup code) live on the server in `domains/viontrix.com/vx-config.php`, outside the web root. Never commit them.

The site is cloned into `public_html/app` on Hostinger; `public_html/.htaccess` routes every request there.
Every push to `main` is deployed to viontrix.com.
