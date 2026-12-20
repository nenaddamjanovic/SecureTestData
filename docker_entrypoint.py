"""Samo lokalni Docker demo; host port se objavljuje isključivo na loopback adresi."""
from app import create_app

if __name__=='__main__':
    create_app().run(host='0.0.0.0',port=5000,debug=False,use_reloader=False)
