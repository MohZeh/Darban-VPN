//go:build linux

// The texts of the link page. app_first, open, open_button and otherwise are for the page with the button that opens the app.

package linkd

const style = "body{font-family:system-ui,sans-serif;background:#f4f5f7;color:#1c2024;margin:0;padding:24px}\nmain{max-width:30rem;margin:auto;background:#fff;border-radius:12px;padding:24px;box-shadow:0 1px 4px #0002}\nh1{font-size:1.25rem;margin-top:0}li{margin:.5rem 0}\na.button{display:block;box-sizing:border-box;width:100%;padding:14px;margin:16px 0;border:0;border-radius:8px;\nbackground:#1a5fb4;color:#fff;font-size:1rem;text-align:center;text-decoration:none}\na.second{padding:13px;border:1px solid #1a5fb4;background:none;color:#1a5fb4}\np.small{font-size:.875rem;color:#555}\n@media(prefers-color-scheme:dark){body{background:#17191c;color:#e6e8eb}main{background:#23262a}p.small{color:#aab}li a{color:#8ab8f0}a.second{border-color:#8ab8f0;color:#8ab8f0}}"

var apps = map[string]string{
	"android": "https://play.google.com/store/apps/details?id=net.openvpn.openvpn",
	"ios":     "https://apps.apple.com/app/openvpn-connect/id590379981",
	"desktop": "https://openvpn.net/client/",
}

var texts = map[string]map[string]string{
	"en": {
		"title":        "VPN profile",
		"heading":      "VPN profile for {name}",
		"lasts":        "This link works until its time is up, or until a connection with this profile is seen, whichever comes first. Until then you can open it again.",
		"install":      "<a href=\"{app}\">Install the OpenVPN Connect app</a>.",
		"download":     "Press <b>Download profile</b>, then open the downloaded file: it opens in OpenVPN Connect. If it does not, open the app and import the file from your downloads.",
		"connect":      "In the app, press <b>Connect</b>.",
		"button":       "Download profile",
		"app_first":    "First <a href=\"{app}\">install the OpenVPN Connect app</a>, if this device does not have it yet. Then come back to this page.",
		"open":         "Press <b>Open in OpenVPN Connect</b>. The app opens and asks about the profile: accept it.",
		"open_button":  "Open in OpenVPN Connect",
		"otherwise":    "If nothing happens, press <b>Download profile</b>, then open the downloaded file. If it does not open in OpenVPN Connect, open the app and import the file from your downloads.",
		"private":      "This file holds a private key. Do not share it.",
		"gone_heading": "This link is no longer valid",
		"gone":         "Its time is up, it was cancelled, or a connection with this profile was already seen. If you did not connect yourself, tell the server administrator right away.",
	},
	"fa": {
		"title":        "پروفایل VPN",
		"heading":      "پروفایل VPN برای {name}",
		"lasts":        "این لینک تا پایان مهلتش کار می\u200cکند، یا تا وقتی که اتصالی با این پروفایل دیده شود؛ هر کدام زودتر باشد. تا آن زمان می\u200cتوانید دوباره بازش کنید.",
		"install":      "<a href=\"{app}\">برنامهٔ OpenVPN Connect را نصب کنید</a>.",
		"download":     "روی <b>دانلود پروفایل</b> بزنید و فایل دانلودشده را باز کنید تا در OpenVPN Connect باز شود. اگر باز نشد، برنامه را باز کنید و فایل را از پوشهٔ دانلودها وارد کنید.",
		"connect":      "در برنامه روی <b>Connect</b> بزنید.",
		"button":       "دانلود پروفایل",
		"app_first":    "اول <a href=\"{app}\">برنامهٔ OpenVPN Connect را نصب کنید</a>، اگر روی این دستگاه نیست. بعد به همین صفحه برگردید.",
		"open":         "روی <b>باز کردن در OpenVPN Connect</b> بزنید. برنامه باز می\u200cشود و دربارهٔ پروفایل می\u200cپرسد؛ آن را بپذیرید.",
		"open_button":  "باز کردن در OpenVPN Connect",
		"otherwise":    "اگر اتفاقی نیفتاد، روی <b>دانلود پروفایل</b> بزنید و فایل دانلودشده را باز کنید. اگر در OpenVPN Connect باز نشد، برنامه را باز کنید و فایل را از پوشهٔ دانلودها وارد کنید.",
		"private":      "این فایل کلید خصوصی دارد. آن را برای کسی نفرستید.",
		"gone_heading": "این لینک دیگر کار نمی\u200cکند",
		"gone":         "مهلت آن تمام شده، لغو شده، یا اتصالی با این پروفایل دیده شده است. اگر خودتان وصل نشده\u200cاید، فوراً به مدیر سرور خبر دهید.",
	},
}
