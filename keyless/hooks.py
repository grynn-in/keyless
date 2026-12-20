app_name = "keyless"
app_title = "Keyless"
app_publisher = "Grynn GmbH"
app_description = "Passwordless accounts for the Frappe Framework — passkeys, magic links, and email OTP."
app_email = "deepak.pai@grynn.in"
app_license = "mit"

# Frappe itself is implicit. Listing it here makes Frappe's pilot refuse the app
# (it expects every app named here in [tool.bench.frappe-dependencies], minus frappe).
required_apps = []

export_python_type_annotations = True

add_to_apps_screen = [
	{
		"name": "keyless",
		"logo": "/assets/keyless/images/keyless-mark.svg",
		"title": "Keyless",
		"route": "/app/keyless-settings",
		"has_permission": "keyless.api.settings.can_show_app",
	}
]

after_install = "keyless.install.after_install"
after_migrate = "keyless.install.after_migrate"
before_uninstall = "keyless.install.before_uninstall"

app_include_js = ["keyless.bundle.js"]
app_include_css = ["keyless.bundle.css"]
web_include_js = ["keyless_web.bundle.js"]
web_include_css = ["keyless_web.bundle.css"]

website_route_rules = [
	{"from_route": "/keyless/login", "to_route": "keyless_login"},
]

auth_hooks = ["keyless.auth.request_auth"]
before_request = ["keyless.password_policy.block_oauth_password_grant"]

# Password policy is enforced here, not by overriding the `login` method:
# Frappe logs in from LoginManager() before any whitelisted method runs.
before_login = "keyless.auth.before_login"
on_login = "keyless.auth.on_login"
on_logout = "keyless.auth.on_logout"
# A fresh sign-in counts as recent re-authentication for step-up (audit M-3).
on_session_creation = "keyless.stepup.on_session_creation"

extend_bootinfo = "keyless.boot.extend_bootinfo"

doc_events = {
	"User": {
		"validate": "keyless.user.validate_user",
		"after_insert": "keyless.user.after_user_insert",
		"on_trash": "keyless.user.on_user_trash",
		"on_update": "keyless.user.on_user_update",
	}
}

scheduler_events = {
	"daily": ["keyless.tasks.purge_old_audit_logs"],
}

# Translation
translated_languages_for_setup = ["en", "de", "fr"]
