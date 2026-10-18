"""Pages of the Check Point decoy's SSL Network Extender portal.

``LOGIN_PAGE`` is the login document a gateway serves at ``/extender.html`` and after a
``POST /post``, as captured from a production appliance on 2026-11-24 (markup only; no address,
name or certificate of that appliance is kept anywhere). It is stock vendor markup, which is
the point: a portal that looked hand-made would be a fingerprint.

The three scripts the page loads were not captured. ``COOKIES_JS``, ``MESSAGES_JS`` and
``CODE_JS`` are written for the decoy and define exactly the names the captured page uses, so it
renders in a browser. A client that compares them byte for byte with a real gateway's will see
the difference; one that fetches the login page and posts the form will not.
"""

import base64
import zlib

# The login document, byte for byte (9,400 bytes, SHA-256 d4ab069813f67ed1...). Stored compressed
# and Base64-encoded because it carries trailing whitespace and long lines that a formatter or a
# whitespace hook would silently change, and a changed length is a changed fingerprint.
_LOGIN_PAGE_Z = """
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
GQVq66FRR05z53sj9R+Azv8HLYV1Dg==
"""
LOGIN_PAGE = zlib.decompress(base64.b64decode(_LOGIN_PAGE_Z)).decode("utf-8")
LOGIN_PAGE_SHA256 = "d4ab069813f67ed1238fbcb677c6163c246a088d45c2498df521172e42cfbb86"

ROOT_PAGE = """<script src="cookies.js"></script>
<script>document.write(conn_html)</script>
\t<HEAD>
\t\t<TITLE>Check Point SSL Network Extender</TITLE>
\t\t<META http-equiv="Content-Type" content="text/html; charset=UTF-8">
\t\t<META HTTP-EQUIV="Pragma" CONTENT="no-cache">
\t\t<META HTTP-EQUIV="Expires" CONTENT="-1">
\t\t<script src="theme/js/code.js"></script>
\t\t<style>
\t\t\t* { margin: 0; }
\t\t\tbody { background: #f1f5ff; font-family: Segoe UI, Segoe UI Light, calibri, arial; font-size: 14px; color: #384c4e; }
\t\t\t#banner { background: url(theme/images/banner_background.png) repeat-x top left; height: 97px; }
\t\t\t#banner h1 { float: right; font-size: 18px; font-weight: normal; color: #fff; margin: 38px 24px 0px 0px; }
\t\t\t.main-text { font-size: 14px; color: #384c6e; padding: 40px 24px; }
\t\t\ta { color: #5590ff; text-decoration: none; }
\t\t</style>
\t</HEAD>
\t<body dir=ltr onload="focusConnect()">
\t\t<div id="banner">
\t\t\t<img src="theme/images/cp_logo.png" width="197" height="97" alt="Check Point" style="float: left;" />
\t\t\t<h1><script>document.write(snx)</script></h1>
\t\t</div>
\t\t<div class="main-text">
\t\t\t<a href="extender.html" id="connect_link" onclick="return openExtender();"><script>document.write(connect_link)</script></a>
\t\t</div>
\t</body>
</html>
"""

COOKIES_JS = """var conn_html = '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN"><html>';
function setCookie(name, value) { document.cookie = name + "=" + escape(value) + "; path=/; secure"; }
function getCookie(name) {
	var parts = document.cookie.split("; ");
	for (var i = 0; i < parts.length; i++) {
		var pair = parts[i].split("=");
		if (pair[0] == name) { return unescape(pair[1]); }
	}
	return null;
}
function delCookie(name) { document.cookie = name + "=; path=/; expires=Thu, 01-Jan-70 00:00:01 GMT"; }
function load_stylesheet(name) { document.write('<link rel="stylesheet" type="text/css" href="theme/' + name + '">'); }
function onButtOut(normal, pressed) { return true; }
if (!getCookie("host")) { setCookie("host", location.hostname); }
if (!getCookie("language")) { setCookie("language", "english"); }
if (!getCookie("skin")) { setCookie("skin", "skin1"); }
var CURRENT_DIRECTION = "ltr";
document.write('<script src="/language/chkp/' + (getCookie("language") || "english") + '/messages.js"><\\/script>');
"""

MESSAGES_JS = """var snx = "SSL Network Extender";
var user_auth = "Please enter your user name and password.";
var user_name = "User name:";
var password = "Password:";
var SecureId_label = "SecurID code:";
var SecureId_link = "Use SecurID";
var SecureId_hide = "Do not use SecurID";
var ok_button = "OK";
var cancel_button = "Cancel";
var connect_link = "Connect";
var copyright = "Check Point Software Technologies Ltd. All rights reserved.";
var proxy_table = '<table cellpadding="0" cellspacing="0" border="0" width="100%">';
"""

CODE_JS = """function focusConnect() {
\tvar link = document.getElementById("connect_link");
\tif (link) { link.focus(); }
}
// The login dialog opens in a window of its own, sized for the 420 x 270 table it holds; its
// Cancel button closes that window. If the browser refuses the pop-up, the link is followed.
function openExtender() {
\tvar left = Math.max(0, (screen.width - 460) / 2), top = Math.max(0, (screen.height - 400) / 2);
\tvar features = "width=460,height=400,left=" + left + ",top=" + top +
\t\t",resizable=no,scrollbars=no,status=no,toolbar=no,menubar=no,location=no";
\tvar win = window.open("extender.html", "snx_login", features);
\tif (win) { win.focus(); return false; }
\treturn true;
}
"""
