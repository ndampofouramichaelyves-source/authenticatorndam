[app]
title = Authentificateur
package.name = authenticator
package.domain = org.projet
source.dir = .
source.include_exts = py
source.exclude_dirs = figures, .github, bin, .buildozer
version = 1.0
requirements = python3,kivy
orientation = portrait
fullscreen = 0
android.archs = arm64-v8a, armeabi-v7a
android.api = 33
android.minapi = 24
android.accept_sdk_license = True
android.ndk = 25b
p4a.branch = v2024.01.21
[buildozer]
log_level = 2
warn_on_root = 1
