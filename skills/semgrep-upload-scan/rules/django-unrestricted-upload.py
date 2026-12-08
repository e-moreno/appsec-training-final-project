# Test cases for django-unrestricted-upload.yaml. Run: semgrep --test --metrics=off <this folder>
# "ruleid:" marks a line that must match; "ok:" marks a line that must not.
import os
import shutil
import uuid

from django import forms
from django.conf import settings
from django.conf.urls.static import static
from django.core.files.storage import default_storage
from django.db import models
from django.utils.text import get_valid_filename

ALLOWED_EXTENSIONS = {"png", "jpg", "pdf"}


# ---- Rule 1: views ---------------------------------------------------------------

def vtm_style_upload(request, project_id):
    guid = str(uuid.uuid4())
    extension = request.FILES['file'].name.split(".")[-1]
    name = request.POST.get('name', False) + "." + extension
    # ruleid: django-upload-client-controlled-filename
    upload_path = store_uploaded_file(name, guid, request.FILES['file'])
    return upload_path


def vtm_style_profile(request, user, form):
    if form.is_valid():
        # form.is_valid() does not restrict the file type, so this is still a finding.
        # ruleid: django-upload-client-controlled-filename
        user.userprofile.image = store_uploaded_img(request.FILES['picture'].name, str(uuid.uuid4()), request.FILES['picture'])


def raw_open_write(request):
    upload = request.FILES["doc"]
    # ruleid: django-upload-client-controlled-filename
    with open(os.path.join(settings.MEDIA_ROOT, upload.name), "wb") as fh:
        for chunk in upload.chunks():
            fh.write(chunk)


def storage_save(request):
    upload = request.FILES.get("doc")
    # ruleid: django-upload-client-controlled-filename
    default_storage.save(upload.name, upload)


def allow_listed(request):
    upload = request.FILES["doc"]
    ext = upload.name.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        return None
    # ok: django-upload-client-controlled-filename
    default_storage.save(upload.name, upload)


def allow_listed_block(request):
    upload = request.FILES["doc"]
    ext = upload.name.rsplit(".", 1)[-1].lower()
    if ext in ALLOWED_EXTENSIONS:
        # ok: django-upload-client-controlled-filename
        default_storage.save(upload.name, upload)


def server_generated_name(request):
    upload = request.FILES["doc"]
    stored = f"{uuid.uuid4().hex}.bin"
    # ok: django-upload-client-controlled-filename
    default_storage.save(stored, upload)


def validator_guard(request):
    upload = request.FILES["doc"]
    if not is_allowed_upload(upload):
        return None
    # ok: django-upload-client-controlled-filename
    default_storage.save(upload.name, upload)


# ---- Rule 2: storage helpers -------------------------------------------------------

def store_uploaded_file(title, uuid, uploaded_file):
    upload_dir_path = settings.MEDIA_ROOT + '/' + uuid
    # ruleid: django-upload-helper-unsanitized-name, django-upload-helper-path-traversal
    destination_path = os.path.join(upload_dir_path, title)
    # ruleid: django-upload-helper-os-system-command
    os.system("mv " + uploaded_file.temporary_file_path() + " " + destination_path)
    return destination_path


def store_url_data(url, uuid, name, _file):
    upload_dir_path = settings.MEDIA_ROOT + '/' + uuid
    # ruleid: django-upload-helper-unsanitized-name, django-upload-helper-path-traversal
    with open("%s/%s" % (upload_dir_path, name), 'wb') as f:
        f.write(_file)


def save_upload_safely(name, data):
    clean = get_valid_filename(os.path.basename(name))
    ext = clean.rsplit(".", 1)[-1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("type not allowed")
    # ok: django-upload-helper-unsanitized-name
    with open(os.path.join(settings.MEDIA_ROOT, clean), "wb") as fh:
        fh.write(data)


# ---- Rule 3: fields --------------------------------------------------------------

class ProjectFileForm(forms.Form):
    # ruleid: django-filefield-without-validators
    file = forms.FileField(required=False)


class SafeForm(forms.Form):
    # ok: django-filefield-without-validators
    file = forms.FileField(validators=[FileExtensionValidator(["pdf"])])


class Attachment(models.Model):
    # ruleid: django-filefield-without-validators
    blob = models.FileField(upload_to="attachments/")


# ---- Rule 4: configuration ---------------------------------------------------------

urlpatterns = []
# ruleid: django-media-served-from-app-origin, django-media-served-without-auth
urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)


# ---- Rule 5: shell command built from a storage helper's name -------------------------

def store_with_shell_safe(title, uuid, uploaded_file):
    destination_path = os.path.join("/media", get_valid_filename(title))
    # ok: django-upload-helper-os-system-command
    os.system("mv " + uploaded_file.temporary_file_path() + " " + destination_path)


def store_with_shell_quoted(title, uuid, uploaded_file):
    # shlex.quote stops shell injection, but '../' still reaches the path, so the path rules flag it.
    # ruleid: django-upload-helper-unsanitized-name, django-upload-helper-path-traversal
    destination_path = os.path.join("/media", shlex.quote(title))
    # ok: django-upload-helper-os-system-command
    os.system("mv " + uploaded_file.temporary_file_path() + " " + destination_path)


# ---- Rule 6: path traversal in a storage helper ------------------------------------------

def store_by_name_safe(name, data):
    clean = os.path.basename(name)
    # ok: django-upload-helper-path-traversal
    return os.path.join("/media", clean)


def store_by_server_name(name, data):
    # ok: django-upload-helper-path-traversal
    return os.path.join("/media", f"{uuid.uuid4().hex}.bin")


# ---- Rule 7: media served without an access check (also matched by rule 4) ---------------

def media_route_with_check():
    # ok: django-media-served-without-auth
    return serve_media_with_membership_check


# ---- Rule 8: server-side fetch of a client-supplied URL (SSRF) ---------------------------

def fetch_upload_url(request):
    url = request.POST.get('url')
    # ruleid: django-upload-url-ssrf
    return requests.get(url, timeout=15)


def fetch_upload_url_allow_listed(request):
    url = request.POST.get('url')
    if url in ALLOWED_UPLOAD_HOSTS:
        # ok: django-upload-url-ssrf
        return requests.get(url, timeout=15)
    return None
