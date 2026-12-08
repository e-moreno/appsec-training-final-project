# Test cases for upload-discovery.yaml. Run: semgrep --test --metrics=off skills/upload-discovery-sweep/rules/
# "ruleid:" = the rule must match the next line; "ok:" = it must not.
import os
import shutil
import subprocess
import mimetypes
import urllib.request

import requests
from django import forms
from django.db import models
from django.conf import settings
from django.conf.urls.static import static
from django.core.files.storage import default_storage
from django.http import FileResponse
from rest_framework.parsers import MultiPartParser


def view(request):
    # ruleid: upload-entry-request-files
    f = request.FILES['file']
    # ok: upload-entry-request-files
    data = request.POST['title']
    return f, data


class UploadForm(forms.Form):
    # ruleid: upload-entry-file-field
    file = forms.FileField(required=False)
    # ruleid: upload-entry-file-field
    picture = forms.ImageField()
    # ok: upload-entry-file-field
    title = forms.CharField()


class Doc(models.Model):
    # ruleid: upload-entry-file-field
    attachment = models.FileField(upload_to='docs/')


class UploadAPI:
    # ruleid: upload-entry-api-parser
    parser_classes = [MultiPartParser]


def fetch(url):
    # ruleid: upload-indirect-url-fetch
    r = requests.get(url, timeout=5)
    # ruleid: upload-indirect-url-fetch
    urllib.request.urlopen(url)
    return r


def store(path, upload, name):
    # ruleid: upload-sink-file-write
    with open(path, 'wb') as fh:
        # ruleid: upload-sink-file-write
        for chunk in upload.chunks():
            fh.write(chunk)
    # ruleid: upload-sink-file-write
    open(path, mode="w")
    # ruleid: upload-sink-file-write
    default_storage.save(name, upload)
    # ruleid: upload-sink-fs-operation
    os.system("mv " + path + " /tmp/x")
    # ruleid: upload-sink-fs-operation
    shutil.move(path, "/tmp/x")
    # ruleid: upload-sink-fs-operation
    subprocess.run(["ls", path])
    # ruleid: upload-sink-media-root
    return settings.MEDIA_ROOT + '/' + name


def serve(path):
    # ruleid: upload-serve-file-read
    fh = open(path, 'rb')
    # A write is a sink, not a read (upload-serve-file-read must not match).
    # ruleid: upload-sink-file-write
    other = open(path, 'wb')
    # ruleid: upload-serve-media
    resp = FileResponse(fh)
    # ruleid: upload-serve-media
    resp['Content-Disposition'] = 'attachment'
    # ruleid: upload-serve-media
    mimetypes.guess_type(path)
    return resp, other


# ruleid: upload-serve-media
urlpatterns = static(settings.MEDIA_URL, document_root='/tmp')
