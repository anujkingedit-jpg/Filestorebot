from app import telegram, MAIN_TOKEN, BASE, HOOK, DEMO
if DEMO: raise SystemExit('Disable DEMO_MODE before configuring Telegram.')
telegram(MAIN_TOKEN,'setChatMenuButton',{'menu_button':{'type':'web_app','text':'File Xtream','web_app':{'url':BASE+'/'}}})
telegram(MAIN_TOKEN,'setWebhook',{'url':BASE+'/telegram/webhook','secret_token':HOOK,'allowed_updates':['message']})
print('Main bot menu and webhook configured. Send /start in Telegram.')
