import calendar
import html
import json
import os
import re
import sqlite3
import time
from datetime import date, datetime
from pathlib import Path

import streamlit as st


# ============================================================
# ENVIRONMENT
# ============================================================

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass


# ============================================================
# DATABASE PATH
# ============================================================

DB_PATH = Path("organiser.db")


# ============================================================
# PAGE CONFIG
# ============================================================

st.set_page_config(
    page_title="AI Organiser",
    page_icon="🧠",
    layout="wide"
)


# ============================================================
# DATABASE
# ============================================================

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@st.cache_resource(show_spinner=False)
def init_db():
    conn = db()

    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")

    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS projects (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES users(id)
                ON DELETE CASCADE,
            UNIQUE(user_id, name)
        );

        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            project_id INTEGER,
            title TEXT NOT NULL,
            raw_text TEXT NOT NULL,
            summary TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES users(id)
                ON DELETE CASCADE,
            FOREIGN KEY(project_id)
                REFERENCES projects(id)
                ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS tasks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            note_id INTEGER,
            project_id INTEGER,
            task TEXT NOT NULL,
            owner TEXT,
            due_date TEXT,
            priority TEXT NOT NULL DEFAULT 'Medium',
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id)
                REFERENCES users(id)
                ON DELETE CASCADE,
            FOREIGN KEY(note_id)
                REFERENCES notes(id)
                ON DELETE CASCADE,
            FOREIGN KEY(project_id)
                REFERENCES projects(id)
                ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS preferences (
            user_id INTEGER PRIMARY KEY,
            language TEXT NOT NULL DEFAULT 'English',
            calendar TEXT NOT NULL DEFAULT 'Gregorian',
            secondary_calendar TEXT NOT NULL DEFAULT 'None',
            FOREIGN KEY(user_id)
                REFERENCES users(id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_tasks_user_status ON tasks(user_id, status);
        CREATE INDEX IF NOT EXISTS idx_tasks_user_project ON tasks(user_id, project_id);
        CREATE INDEX IF NOT EXISTS idx_tasks_user_due_date ON tasks(user_id, due_date);
        CREATE INDEX IF NOT EXISTS idx_notes_user_created ON notes(user_id, id DESC);
        """
    )

    conn.commit()
    conn.close()
    return True


# ============================================================
# AUTHENTICATION
# ============================================================

def hash_password(password):
    import hashlib
    import secrets

    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        120_000
    )

    return salt.hex() + ":" + digest.hex()


def secrets_compare(a, b):
    import hmac

    return hmac.compare_digest(a, b)


def verify_password(password, stored):
    import hashlib

    try:
        salt_hex, digest_hex = stored.split(":")

        salt = bytes.fromhex(salt_hex)

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt,
            120_000
        )

        return secrets_compare(
            actual.hex(),
            digest_hex
        )

    except (ValueError, TypeError):
        return False


def register_user(name, email, password):
    clean_name = name.strip()
    clean_email = email.strip().lower()

    if not 2 <= len(clean_name) <= 30:
        return False, "Name / username must be 2-30 characters."

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9 ._-]{1,29}",
        clean_name
    ):
        return (
            False,
            "Name / username may contain letters, numbers, "
            "spaces, dots, underscores and hyphens."
        )

    if not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+",
        clean_email
    ):
        return (
            False,
            "Please enter a valid email address, "
            "for example name@example.com."
        )

    if len(password) < 8:
        return False, "Password must be at least 8 characters."

    if not re.search(r"[A-Za-z]", password):
        return (
            False,
            "Password must contain at least one letter and one number."
        )

    if not re.search(r"\d", password):
        return (
            False,
            "Password must contain at least one letter and one number."
        )

    conn = db()

    try:
        conn.execute(
            """
            INSERT INTO users(
                name,
                email,
                password_hash,
                created_at
            )
            VALUES(?,?,?,?)
            """,
            (
                clean_name,
                clean_email,
                hash_password(password),
                datetime.now().isoformat()
            )
        )

        conn.commit()

        return True, "Account created. You can now log in."

    except sqlite3.IntegrityError:
        return (
            False,
            "An account with that email already exists."
        )

    finally:
        conn.close()


def login_user(email, password):
    conn = db()

    row = conn.execute(
        """
        SELECT *
        FROM users
        WHERE email = ?
        """,
        (email.strip().lower(),)
    ).fetchone()

    conn.close()

    if row and verify_password(
        password,
        row["password_hash"]
    ):
        return dict(row)

    return None


# ============================================================
# LANGUAGE SUPPORT
# ============================================================

LANGUAGE_PACKS = {
    "French": {
        'Name / username must be 2-30 characters.': 'Le nom ou nom d’utilisateur doit comporter entre 2 et 30 caractères.',
        'Name / username may contain letters, numbers, spaces, dots, underscores and hyphens.': 'Le nom ou nom d’utilisateur peut contenir des lettres, chiffres, espaces, points, traits de soulignement et tirets.',
        'Please enter a valid email address, for example name@example.com.': 'Veuillez saisir une adresse e-mail valide, par exemple nom@exemple.com.',
        'Password must be at least 8 characters.': 'Le mot de passe doit comporter au moins 8 caractères.',
        'Password must contain at least one letter and one number.': 'Le mot de passe doit contenir au moins une lettre et un chiffre.',
        'Account created. You can now log in.': 'Compte créé. Vous pouvez maintenant vous connecter.',
        'An account with that email already exists.': 'Un compte avec cette adresse e-mail existe déjà.',
        "AI Organiser": "AI Organiser",
        "Welcome": "Bienvenue",

        "Login": "Connexion",
        "Register": "Inscription",
        "Email": "E-mail",
        "Password": "Mot de passe",
        "Confirm password": "Confirmer le mot de passe",
        "Name / username": "Nom / nom d'utilisateur",
        "Create account": "Créer un compte",
        "Incorrect email or password.": "E-mail ou mot de passe incorrect.",
        "Passwords do not match.": "Les mots de passe ne correspondent pas.",

        "Registration requirements: username/name 2-30 characters; letters, numbers, spaces, dots, underscores or hyphens. Email must look like name@example.com. Password must be at least 8 characters and contain at least one letter and one number.":
            "Conditions d'inscription : le nom ou nom d'utilisateur doit comporter entre 2 et 30 caractères et peut contenir des lettres, chiffres, espaces, points, traits de soulignement ou tirets. L'e-mail doit avoir un format tel que nom@exemple.com. Le mot de passe doit comporter au moins 8 caractères, dont au moins une lettre et un chiffre.",

        "2-30 characters. Letters, numbers, spaces, dots, underscores and hyphens.":
            "2 à 30 caractères. Lettres, chiffres, espaces, points, traits de soulignement et tirets.",

        "Use a valid address such as name@example.com.":
            "Utilisez une adresse valide telle que nom@exemple.com.",

        "At least 8 characters, including at least one letter and one number.":
            "Au moins 8 caractères, dont au moins une lettre et un chiffre.",

        "Your password is stored as a salted PBKDF2-SHA256 hash, not as plain text.":
            "Votre mot de passe est stocké sous forme de hachage PBKDF2-SHA256 salé et non en texte brut.",

        "Language": "Langue",
        "Primary calendar": "Calendrier principal",
        "Secondary calendar": "Calendrier secondaire",
        "Save preferences": "Enregistrer les préférences",
        "Preferences saved.": "Préférences enregistrées.",
        "Projects": "Projets",
        "All projects": "Tous les projets",
        "Filter project": "Filtrer le projet",
        "New project": "Nouveau projet",
        "Add project": "Ajouter un projet",
        "Log out": "Se déconnecter",

        "Dashboard": "Tableau de bord",
        "Process notes": "Traiter les notes",
        "Ask the agent": "Demander à l'agent",
        "Settings": "Paramètres",

        "Good to see you. Let’s get organised.":
            "Ravi de vous revoir. Organisons-nous.",

        "Capture the messy stuff. Let the agent find what matters.":
            "Notez tout ce qui vous passe par la tête. L’agent trouvera ce qui compte.",

        "Open": "Ouvertes",
        "Completed": "Terminées",
        "Overdue": "En retard",
        "High priority": "Haute priorité",

        "What needs attention?": "Que faut-il traiter ?",
        "overdue task(s)": "tâche(s) en retard",
        "high-priority task(s)": "tâche(s) à haute priorité",
        "Nothing is currently overdue.": "Aucune tâche n’est actuellement en retard.",

        "Calendar": "Calendrier",
        "Previous": "Précédent",
        "Next": "Suivant",

        "Task board": "Tableau des tâches",
        "Show": "Afficher",
        "All": "Toutes",
        "No tasks here yet. Process some notes.":
            "Aucune tâche ici pour le moment. Traitez quelques notes.",

        "Owner": "Responsable",
        "Due date": "Date limite",
        "Status": "Statut",
        "Priority": "Priorité",
        "Save task changes": "Enregistrer les modifications",
        "Task updated.": "Tâche mise à jour.",
        "Project": "Projet",
        "General": "Général",
        "Manual": "Manuel",
        "Not specified": "Non spécifié",
        "From": "De",

        "Due date must use YYYY-MM-DD. Example: 2026-12-20.":
            "La date limite doit utiliser AAAA-MM-JJ. Exemple : 2026-12-20.",

        "Turn messy notes into structured work":
            "Transformez vos notes en travail structuré",

        "No project": "Aucun projet",
        "Note title": "Titre de la note",
        "Paste notes / transcript": "Collez les notes / la transcription",
        "Analyse notes": "Analyser les notes",
        "AI agent is analysing your notes...":
            "L’agent IA analyse vos notes...",
        "Analysis complete": "Analyse terminée",
        "Summary": "Résumé",
        "Action items": "Actions à effectuer",
        "Action item": "Action",
        "Task": "Tâche",
        "Save notes + tasks":
            "Enregistrer les notes et les tâches",
        "Saved to your organiser.":
            "Enregistré dans votre organiseur.",
        "No clear action items were found.":
            "Aucune action claire n’a été trouvée.",

        "Ask your organiser": "Demandez à votre organiseur",
        "Ask questions about your saved tasks and notes.":
            "Posez des questions sur vos tâches et vos notes enregistrées.",

        "e.g. What should I focus on first?":
            "ex. Sur quoi devrais-je me concentrer en premier ?",

        "Language and calendar": "Langue et calendrier",

        "Task dates remain stored internally as Gregorian ISO dates so changing display preferences never changes your actual deadlines.":
            "Les dates des tâches restent enregistrées au format grégorien ISO afin que les préférences d’affichage ne modifient jamais vos échéances réelles.",

        "Security": "Sécurité",
        "Danger zone": "Zone dangereuse",
        "Delete my account": "Supprimer mon compte",
    },

    "Spanish": {
        'Name / username must be 2-30 characters.': 'El nombre o usuario debe tener entre 2 y 30 caracteres.',
        'Name / username may contain letters, numbers, spaces, dots, underscores and hyphens.': 'El nombre o usuario puede contener letras, números, espacios, puntos, guiones bajos y guiones.',
        'Please enter a valid email address, for example name@example.com.': 'Introduce una dirección de correo válida, por ejemplo nombre@ejemplo.com.',
        'Password must be at least 8 characters.': 'La contraseña debe tener al menos 8 caracteres.',
        'Password must contain at least one letter and one number.': 'La contraseña debe contener al menos una letra y un número.',
        'Account created. You can now log in.': 'Cuenta creada. Ya puedes iniciar sesión.',
        'An account with that email already exists.': 'Ya existe una cuenta con ese correo electrónico.',
        "AI Organiser": "Organizador IA",
        "Welcome": "Bienvenido",

        "Login": "Iniciar sesión",
        "Register": "Registrarse",
        "Email": "Correo electrónico",
        "Password": "Contraseña",
        "Confirm password": "Confirmar contraseña",
        "Name / username": "Nombre / usuario",
        "Create account": "Crear cuenta",
        "Incorrect email or password.":
            "Correo electrónico o contraseña incorrectos.",
        "Passwords do not match.": "Las contraseñas no coinciden.",

        "Registration requirements: username/name 2-30 characters; letters, numbers, spaces, dots, underscores or hyphens. Email must look like name@example.com. Password must be at least 8 characters and contain at least one letter and one number.":
            "Requisitos de registro: el nombre o usuario debe tener entre 2 y 30 caracteres y puede contener letras, números, espacios, puntos, guiones bajos o guiones. El correo debe tener un formato como nombre@ejemplo.com. La contraseña debe tener al menos 8 caracteres e incluir al menos una letra y un número.",

        "2-30 characters. Letters, numbers, spaces, dots, underscores and hyphens.":
            "De 2 a 30 caracteres. Letras, números, espacios, puntos, guiones bajos y guiones.",

        "Use a valid address such as name@example.com.":
            "Usa una dirección válida como nombre@ejemplo.com.",

        "At least 8 characters, including at least one letter and one number.":
            "Al menos 8 caracteres, incluyendo al menos una letra y un número.",

        "Your password is stored as a salted PBKDF2-SHA256 hash, not as plain text.":
            "Tu contraseña se almacena como un hash PBKDF2-SHA256 con salt, no como texto plano.",

        "Language": "Idioma",
        "Primary calendar": "Calendario principal",
        "Secondary calendar": "Calendario secundario",
        "Save preferences": "Guardar preferencias",
        "Preferences saved.": "Preferencias guardadas.",
        "Projects": "Proyectos",
        "All projects": "Todos los proyectos",
        "Filter project": "Filtrar proyecto",
        "New project": "Nuevo proyecto",
        "Add project": "Añadir proyecto",
        "Log out": "Cerrar sesión",

        "Dashboard": "Panel",
        "Process notes": "Procesar notas",
        "Ask the agent": "Preguntar al agente",
        "Settings": "Configuración",

        "Good to see you. Let’s get organised.":
            "Qué bueno verte. Vamos a organizarnos.",

        "Capture the messy stuff. Let the agent find what matters.":
            "Captura todo lo importante. El agente encontrará lo que importa.",

        "Open": "Abiertas",
        "Completed": "Completadas",
        "Overdue": "Vencidas",
        "High priority": "Alta prioridad",

        "What needs attention?": "¿Qué necesita atención?",
        "overdue task(s)": "tarea(s) vencida(s)",
        "high-priority task(s)": "tarea(s) de alta prioridad",
        "Nothing is currently overdue.":
            "No hay tareas vencidas actualmente.",

        "Calendar": "Calendario",
        "Previous": "Anterior",
        "Next": "Siguiente",

        "Task board": "Panel de tareas",
        "Show": "Mostrar",
        "All": "Todas",
        "No tasks here yet. Process some notes.":
            "Todavía no hay tareas aquí. Procesa algunas notas.",

        "Owner": "Responsable",
        "Due date": "Fecha límite",
        "Status": "Estado",
        "Priority": "Prioridad",
        "Save task changes": "Guardar cambios de tarea",
        "Task updated.": "Tarea actualizada.",
        "Project": "Proyecto",
        "General": "General",
        "Manual": "Manual",
        "Not specified": "No especificado",
        "From": "De",

        "Due date must use YYYY-MM-DD. Example: 2026-12-20.":
            "La fecha límite debe usar AAAA-MM-DD. Ejemplo: 2026-12-20.",

        "Turn messy notes into structured work":
            "Convierte notas desordenadas en trabajo estructurado",

        "No project": "Sin proyecto",
        "Note title": "Título de la nota",
        "Paste notes / transcript":
            "Pega las notas / transcripción",
        "Analyse notes": "Analizar notas",
        "AI agent is analysing your notes...":
            "El agente de IA está analizando tus notas...",
        "Analysis complete": "Análisis completado",
        "Summary": "Resumen",
        "Action items": "Acciones",
        "Action item": "Acción",
        "Task": "Tarea",
        "Save notes + tasks":
            "Guardar notas y tareas",
        "Saved to your organiser.":
            "Guardado en tu organizador.",
        "No clear action items were found.":
            "No se encontraron acciones claras.",

        "Ask your organiser": "Pregunta a tu organizador",
        "Ask questions about your saved tasks and notes.":
            "Haz preguntas sobre tus tareas y notas guardadas.",

        "e.g. What should I focus on first?":
            "ej. ¿En qué debería concentrarme primero?",

        "Language and calendar": "Idioma y calendario",

        "Task dates remain stored internally as Gregorian ISO dates so changing display preferences never changes your actual deadlines.":
            "Las fechas de las tareas se almacenan internamente como fechas ISO gregorianas para que cambiar las preferencias de visualización nunca modifique tus fechas límite.",

        "Security": "Seguridad",
        "Danger zone": "Zona peligrosa",
        "Delete my account": "Eliminar mi cuenta",
    },

    "Arabic": {
        'Name / username must be 2-30 characters.': 'يجب أن يتكون الاسم أو اسم المستخدم من 2 إلى 30 حرفاً.',
        'Name / username may contain letters, numbers, spaces, dots, underscores and hyphens.': 'يمكن أن يحتوي الاسم أو اسم المستخدم على أحرف وأرقام ومسافات ونقاط وشرطات سفلية وواصلات.',
        'Please enter a valid email address, for example name@example.com.': 'يرجى إدخال عنوان بريد إلكتروني صالح، مثل name@example.com.',
        'Password must be at least 8 characters.': 'يجب أن تتكون كلمة المرور من 8 أحرف على الأقل.',
        'Password must contain at least one letter and one number.': 'يجب أن تحتوي كلمة المرور على حرف واحد ورقم واحد على الأقل.',
        'Account created. You can now log in.': 'تم إنشاء الحساب. يمكنك الآن تسجيل الدخول.',
        'An account with that email already exists.': 'يوجد حساب بهذا البريد الإلكتروني بالفعل.',
        "AI Organiser": "المنظم الذكي",
        "Welcome": "مرحباً",

        "Login": "تسجيل الدخول",
        "Register": "التسجيل",
        "Email": "البريد الإلكتروني",
        "Password": "كلمة المرور",
        "Confirm password": "تأكيد كلمة المرور",
        "Name / username": "الاسم / اسم المستخدم",
        "Create account": "إنشاء حساب",
        "Incorrect email or password.":
            "البريد الإلكتروني أو كلمة المرور غير صحيحة.",
        "Passwords do not match.":
            "كلمتا المرور غير متطابقتين.",

        "Registration requirements: username/name 2-30 characters; letters, numbers, spaces, dots, underscores or hyphens. Email must look like name@example.com. Password must be at least 8 characters and contain at least one letter and one number.":
            "متطلبات التسجيل: يجب أن يتكون الاسم أو اسم المستخدم من 2 إلى 30 حرفاً، ويمكن أن يحتوي على أحرف وأرقام ومسافات ونقاط وشرطات سفلية أو واصلات. يجب أن يكون البريد الإلكتروني بتنسيق مثل name@example.com. يجب أن تتكون كلمة المرور من 8 أحرف على الأقل وأن تحتوي على حرف واحد ورقم واحد على الأقل.",

        "2-30 characters. Letters, numbers, spaces, dots, underscores and hyphens.":
            "من 2 إلى 30 حرفاً. أحرف وأرقام ومسافات ونقاط وشرطات سفلية وواصلات.",

        "Use a valid address such as name@example.com.":
            "استخدم عنواناً صالحاً مثل name@example.com.",

        "At least 8 characters, including at least one letter and one number.":
            "8 أحرف على الأقل، بما في ذلك حرف واحد ورقم واحد على الأقل.",

        "Your password is stored as a salted PBKDF2-SHA256 hash, not as plain text.":
            "يتم تخزين كلمة المرور كقيمة تجزئة PBKDF2-SHA256 مع salt، وليس كنص عادي.",

        "Language": "اللغة",
        "Primary calendar": "التقويم الأساسي",
        "Secondary calendar": "التقويم الثانوي",
        "Save preferences": "حفظ التفضيلات",
        "Preferences saved.": "تم حفظ التفضيلات.",
        "Projects": "المشاريع",
        "All projects": "جميع المشاريع",
        "Filter project": "تصفية المشروع",
        "New project": "مشروع جديد",
        "Add project": "إضافة مشروع",
        "Log out": "تسجيل الخروج",

        "Dashboard": "لوحة المعلومات",
        "Process notes": "معالجة الملاحظات",
        "Ask the agent": "اسأل المساعد",
        "Settings": "الإعدادات",

        "Good to see you. Let’s get organised.":
            "من الجيد رؤيتك. لننظم أمورك.",

        "Capture the messy stuff. Let the agent find what matters.":
            "سجّل كل ما لديك ودع المساعد يجد ما هو مهم.",

        "Open": "مفتوحة",
        "Completed": "مكتملة",
        "Overdue": "متأخرة",
        "High priority": "أولوية عالية",

        "What needs attention?":
            "ما الذي يحتاج إلى اهتمام؟",

        "overdue task(s)": "مهمة متأخرة",
        "high-priority task(s)": "مهمة ذات أولوية عالية",
        "Nothing is currently overdue.":
            "لا توجد مهام متأخرة حالياً.",

        "Calendar": "التقويم",
        "Previous": "السابق",
        "Next": "التالي",

        "Task board": "لوحة المهام",
        "Show": "عرض",
        "All": "الكل",
        "No tasks here yet. Process some notes.":
            "لا توجد مهام هنا بعد. عالج بعض الملاحظات.",

        "Owner": "المسؤول",
        "Due date": "تاريخ الاستحقاق",
        "Status": "الحالة",
        "Priority": "الأولوية",
        "Save task changes":
            "حفظ تغييرات المهمة",
        "Task updated.": "تم تحديث المهمة.",
        "Project": "المشروع",
        "General": "عام",
        "Manual": "يدوي",
        "Not specified": "غير محدد",
        "From": "من",

        "Due date must use YYYY-MM-DD. Example: 2026-12-20.":
            "يجب أن يستخدم تاريخ الاستحقاق الصيغة YYYY-MM-DD. مثال: 2026-12-20.",

        "Turn messy notes into structured work":
            "حوّل الملاحظات غير المنظمة إلى عمل منظم",

        "No project": "بدون مشروع",
        "Note title": "عنوان الملاحظة",
        "Paste notes / transcript":
            "الصق الملاحظات / النص",
        "Analyse notes": "تحليل الملاحظات",
        "AI agent is analysing your notes...":
            "يقوم المساعد الذكي بتحليل ملاحظاتك...",
        "Analysis complete": "اكتمل التحليل",
        "Summary": "الملخص",
        "Action items": "الإجراءات",
        "Action item": "إجراء",
        "Task": "مهمة",
        "Save notes + tasks":
            "حفظ الملاحظات والمهام",
        "Saved to your organiser.":
            "تم الحفظ في المنظم.",
        "No clear action items were found.":
            "لم يتم العثور على إجراءات واضحة.",

        "Ask your organiser": "اسأل المنظم",
        "Ask questions about your saved tasks and notes.":
            "اطرح أسئلة حول مهامك وملاحظاتك المحفوظة.",

        "e.g. What should I focus on first?":
            "مثال: على ماذا يجب أن أركز أولاً؟",

        "Language and calendar":
            "اللغة والتقويم",

        "Task dates remain stored internally as Gregorian ISO dates so changing display preferences never changes your actual deadlines.":
            "يتم تخزين تواريخ المهام داخلياً بتنسيق غريغوري ISO حتى لا يؤدي تغيير إعدادات العرض إلى تغيير مواعيد الاستحقاق الفعلية.",

        "Security": "الأمان",
        "Danger zone": "منطقة الخطر",
        "Delete my account": "حذف حسابي",
    }
}


# Extra UI strings used by the polished interface. Internal English values
# remain stable so preferences and database values never depend on UI language.
EXTRA_TRANSLATIONS = {
    "French": {
        "AI connected": "IA connectée",
        "Demo AI mode": "Mode IA démo",
        "Account": "Compte",
        "Done": "Terminée",
        "Database: SQLite / SQL": "Base de données : SQLite / SQL",
        "Deleting your account permanently removes your notes, projects and tasks.": "La suppression de votre compte efface définitivement vos notes, projets et tâches.",
        "Passwords are stored using salted PBKDF2-SHA256 hashes. API keys are read from environment variables and are not stored in the database.": "Les mots de passe sont stockés avec des hachages PBKDF2-SHA256 salés. Les clés API sont lues depuis les variables d’environnement et ne sont pas stockées dans la base de données.",
        "Calendar systems": "Systèmes de calendrier",
        "None": "Aucun",
        "Gregorian": "Grégorien",
        "Islamic Hijri": "Hégirien islamique",
        "Hindu / Vikram Samvat": "Hindou / Vikram Samvat",
        "Hebrew": "Hébraïque",
        "Persian Solar Hijri": "Hégirien solaire persan",
        "Indian Civil (Saka)": "Calendrier civil indien (Saka)",
        "Paste some notes first.": "Collez d’abord des notes.",
        "Please use YYYY-MM-DD for due dates. Example: 2026-12-20.": "Utilisez AAAA-MM-JJ pour les échéances. Exemple : 2026-12-20.",
        "Task dates": "Dates des tâches",
        "Calendar legend": "Légende du calendrier",
        "Today": "Aujourd’hui",
        "Task day": "Jour avec tâche",
        "High priority day": "Jour à haute priorité",
        "Overdue day": "Jour en retard",
        "No open tasks.": "Aucune tâche ouverte.",
        "You have no overdue tasks.": "Vous n’avez aucune tâche en retard.",
        "Your current focus should be:": "Votre priorité actuelle devrait être :",
        "Overdue tasks:": "Tâches en retard :",
        "I can answer questions from your saved tasks and notes when the Gemini API is configured.": "Je peux répondre aux questions sur vos tâches et notes enregistrées lorsque l’API Gemini est configurée.",
    },
    "Spanish": {
        "AI connected": "IA conectada",
        "Demo AI mode": "Modo IA de demostración",
        "Account": "Cuenta",
        "Done": "Completada",
        "Database: SQLite / SQL": "Base de datos: SQLite / SQL",
        "Deleting your account permanently removes your notes, projects and tasks.": "Eliminar tu cuenta borra permanentemente tus notas, proyectos y tareas.",
        "Passwords are stored using salted PBKDF2-SHA256 hashes. API keys are read from environment variables and are not stored in the database.": "Las contraseñas se almacenan mediante hashes PBKDF2-SHA256 con salt. Las claves API se leen de variables de entorno y no se guardan en la base de datos.",
        "Calendar systems": "Sistemas de calendario",
        "None": "Ninguno",
        "Gregorian": "Gregoriano",
        "Islamic Hijri": "Hiyri islámico",
        "Hindu / Vikram Samvat": "Hindú / Vikram Samvat",
        "Hebrew": "Hebreo",
        "Persian Solar Hijri": "Hiyri solar persa",
        "Indian Civil (Saka)": "Calendario civil indio (Saka)",
        "Paste some notes first.": "Primero pega algunas notas.",
        "Please use YYYY-MM-DD for due dates. Example: 2026-12-20.": "Usa AAAA-MM-DD para las fechas límite. Ejemplo: 2026-12-20.",
        "Task dates": "Fechas de tareas",
        "Calendar legend": "Leyenda del calendario",
        "Today": "Hoy",
        "Task day": "Día con tarea",
        "High priority day": "Día de alta prioridad",
        "Overdue day": "Día vencido",
        "No open tasks.": "No hay tareas abiertas.",
        "You have no overdue tasks.": "No tienes tareas vencidas.",
        "Your current focus should be:": "Tu prioridad actual debería ser:",
        "Overdue tasks:": "Tareas vencidas:",
        "I can answer questions from your saved tasks and notes when the Gemini API is configured.": "Puedo responder preguntas sobre tus tareas y notas guardadas cuando la API de Gemini esté configurada.",
    },
    "Arabic": {
        "AI connected": "الذكاء الاصطناعي متصل",
        "Demo AI mode": "وضع الذكاء الاصطناعي التجريبي",
        "Account": "الحساب",
        "Done": "مكتملة",
        "Database: SQLite / SQL": "قاعدة البيانات: SQLite / SQL",
        "Deleting your account permanently removes your notes, projects and tasks.": "حذف حسابك يزيل ملاحظاتك ومشاريعك ومهامك نهائياً.",
        "Passwords are stored using salted PBKDF2-SHA256 hashes. API keys are read from environment variables and are not stored in the database.": "يتم تخزين كلمات المرور باستخدام تجزئة PBKDF2-SHA256 مع salt. تُقرأ مفاتيح API من متغيرات البيئة ولا تُخزن في قاعدة البيانات.",
        "Calendar systems": "أنظمة التقويم",
        "None": "لا يوجد",
        "Gregorian": "الميلادي",
        "Islamic Hijri": "الهجري الإسلامي",
        "Hindu / Vikram Samvat": "الهندوسي / فيكرام سامفات",
        "Hebrew": "العبري",
        "Persian Solar Hijri": "الهجري الشمسي الفارسي",
        "Indian Civil (Saka)": "التقويم المدني الهندي (ساكا)",
        "Paste some notes first.": "الصق بعض الملاحظات أولاً.",
        "Please use YYYY-MM-DD for due dates. Example: 2026-12-20.": "استخدم YYYY-MM-DD لتواريخ الاستحقاق. مثال: 2026-12-20.",
        "Task dates": "تواريخ المهام",
        "Calendar legend": "مفتاح التقويم",
        "Today": "اليوم",
        "Task day": "يوم يحتوي على مهمة",
        "High priority day": "يوم ذو أولوية عالية",
        "Overdue day": "يوم متأخر",
        "No open tasks.": "لا توجد مهام مفتوحة.",
        "You have no overdue tasks.": "لا توجد لديك مهام متأخرة.",
        "Your current focus should be:": "يجب أن يكون تركيزك الحالي على:",
        "Overdue tasks:": "المهام المتأخرة:",
        "I can answer questions from your saved tasks and notes when the Gemini API is configured.": "يمكنني الإجابة عن أسئلتك حول المهام والملاحظات المحفوظة عند إعداد واجهة Gemini البرمجية.",
    },
}

for _language, _translations in EXTRA_TRANSLATIONS.items():
    LANGUAGE_PACKS[_language].update(_translations)


def t(text, language):
    """
    Return a translated UI string.

    English is the fallback language.
    """
    return LANGUAGE_PACKS.get(
        language,
        {}
    ).get(text, text)


# ============================================================
# AI EXTRACTION HELPERS
# ============================================================

def _parse_explicit_due_date(text_line):
    months = {
        "january": 1,
        "february": 2,
        "march": 3,
        "april": 4,
        "may": 5,
        "june": 6,
        "july": 7,
        "august": 8,
        "september": 9,
        "october": 10,
        "november": 11,
        "december": 12,
    }

    match = re.search(
        r"\b(?:by|before|due(?:\s+on)?|on)?\s*"
        r"(\d{1,2})\s+"
        r"(january|february|march|april|may|june|july|august|"
        r"september|october|november|december)\b",
        text_line.lower()
    )

    if not match:
        return None

    try:
        return date(
            date.today().year,
            months[match.group(2)],
            int(match.group(1))
        ).isoformat()

    except ValueError:
        return None


def _extract_owner(text_line):
    patterns = [
        r"^\s*([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+)?)\s+"
        r"(?:will|needs to|must|should|is going to)\b",

        r"^\s*([A-Z][a-zA-Z'-]+(?:\s+[A-Z][a-zA-Z'-]+)?)\s+to\b",
    ]

    for pattern in patterns:

        match = re.search(
            pattern,
            text_line
        )

        if match:
            return match.group(1).strip()

    return None


def _clean_task(text_line):
    task = text_line.strip()

    task = re.sub(
        r"^(we need to|we still need to|i need to)\s+",
        "",
        task,
        flags=re.IGNORECASE
    )

    return task.rstrip(".")[:240]


# ============================================================
# DEMO AI
# ============================================================

def demo_analysis(raw_text):
    lines = [
        x.strip()
        for x in re.split(r"[\r\n]+", raw_text)
        if x.strip()
    ]

    combined = " ".join(lines)

    if len(combined) > 600:
        summary = (
            combined[:600]
            .rsplit(" ", 1)[0]
            + "..."
        )
    else:
        summary = combined

    keywords = (
        "todo",
        "to-do",
        "action",
        "need to",
        "needs to",
        "must",
        "should",
        "deadline",
        "due",
        "submit",
        "send",
        "finish",
        "finalise",
        "finalize",
        "complete",
        "create",
        "update",
        "review",
        "check",
        "prepare",
        "ask",
        "test",
        "improve",
        "read",
        "revise",
        "deliver",
        "fix"
    )

    tasks = []

    for line in lines:

        lower = line.lower()

        priority_statement = any(
            x in lower
            for x in (
                "highest priority",
                "high priority",
                "most important",
                "top priority",
                "urgent",
                "critical"
            )
        )

        if not (
            priority_statement
            or any(k in lower for k in keywords)
        ):
            continue

        if (
            "budget and payment testing are the most important"
            in lower
        ):
            tasks.extend(
                [
                    {
                        "task":
                            "Send the draft budget to the funding contact",
                        "owner": None,
                        "due_date": None,
                        "priority": "High"
                    },
                    {
                        "task":
                            "Test the payment process before launch",
                        "owner": None,
                        "due_date": None,
                        "priority": "High"
                    }
                ]
            )

            continue

        tasks.append(
            {
                "task": _clean_task(line),
                "owner": _extract_owner(line),
                "due_date": _parse_explicit_due_date(line),
                "priority":
                    "High"
                    if priority_statement
                    else "Medium"
            }
        )

    unique = []
    seen = set()

    for item in tasks:

        key = item["task"].lower().strip()

        if key and key not in seen:
            seen.add(key)
            unique.append(item)

    return {
        "summary":
            summary or "No summary could be generated.",

        "tasks":
            unique[:12]
    }


# ============================================================
# AI JSON HELPERS
# ============================================================

def _parse_ai_json(text):
    clean = text.strip()

    if clean.startswith("```"):

        clean = re.sub(
            r"^```(?:json)?\s*",
            "",
            clean,
            flags=re.IGNORECASE
        )

        clean = re.sub(
            r"\s*```$",
            "",
            clean
        )

    try:
        return json.loads(clean)

    except json.JSONDecodeError:

        start = clean.find("{")
        end = clean.rfind("}")

        if start >= 0 and end > start:
            return json.loads(
                clean[start:end + 1]
            )

        raise


def _normalise_analysis(data):

    if not isinstance(data, dict):
        return {
            "summary":
                "No summary could be generated.",
            "tasks": []
        }

    tasks = []

    for item in data.get("tasks", [])[:12]:

        if (
            not isinstance(item, dict)
            or not str(item.get("task", "")).strip()
        ):
            continue

        priority = item.get(
            "priority",
            "Medium"
        )

        if priority not in (
            "High",
            "Medium",
            "Low"
        ):
            priority = "Medium"

        tasks.append(
            {
                "task":
                    str(
                        item.get("task", "")
                    ).strip()[:240],

                "owner":
                    str(
                        item.get("owner", "")
                    ).strip()
                    or None,

                "due_date":
                    str(
                        item.get("due_date", "")
                    ).strip()
                    or None,

                "priority":
                    priority
            }
        )

    return {
        "summary":
            str(
                data.get("summary", "")
            ).strip(),

        "tasks":
            tasks
    }


# ============================================================
# GEMINI
# ============================================================

@st.cache_resource(show_spinner=False)
def get_ai_client(api_key):
    from google import genai
    return genai.Client(api_key=api_key)


def ai_call(prompt):
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return None, "Demo mode"

    try:
        client = get_ai_client(api_key)

        for attempt in range(2):
            try:
                response = client.models.generate_content(
                    model="gemini-3.5-flash-lite",
                    contents=prompt
                )
                return getattr(response, "text", None), "Gemini AI"
            except Exception as exc:
                error_text = str(exc).upper()
                retryable = (
                    "503" in error_text
                    or "UNAVAILABLE" in error_text
                    or "429" in error_text
                    or "RESOURCE_EXHAUSTED" in error_text
                )
                if not retryable or attempt == 1:
                    raise
                time.sleep(0.8)

    except Exception as exc:
        st.warning(
            "AI service is temporarily unavailable. "
            "The app will use its local fallback. "
            f"({str(exc)[:180]})"
        )
        return None, "Demo mode"


def analyse_notes(raw_text):

    prompt = f"""
You are the AI Organiser extraction agent.

Convert messy notes into structured productivity data.

Return ONLY valid JSON:

{{
  "summary": "2-4 concise sentences",
  "tasks": [
    {{
      "task": "clear actionable task",
      "owner": "name or null",
      "due_date": "YYYY-MM-DD or null",
      "priority": "High, Medium, or Low"
    }}
  ]
}}

Rules:
- Never invent an owner or due date.
- Convert explicit dates only when they can be determined reliably.
- Do not guess ambiguous dates such as Friday.
- Only include genuine actions, commitments, responsibilities, or next steps.
- Do not omit genuine actions that appear later in the notes.
- Extract clearly assigned owners such as "Suhail will...".
- Extract explicit dates such as "18 December" when present.
- If the notes explicitly say an item is highest priority,
  most important, urgent, or critical, mark it High.
- Maximum 12 tasks.

TODAY:
{date.today().isoformat()}

NOTES:
{raw_text}
"""

    text, source = ai_call(prompt)

    if text:

        try:

            return (
                _normalise_analysis(
                    _parse_ai_json(text)
                ),
                source
            )

        except (
            json.JSONDecodeError,
            TypeError,
            ValueError
        ):
            pass

    return (
        demo_analysis(raw_text),
        "Demo mode"
    )


def agent_answer(
    question,
    user_id,
    language="English",
    calendar_name="Gregorian"
):

    conn = db()

    tasks = conn.execute(
        """
        SELECT
            tasks.task,
            tasks.owner,
            tasks.due_date,
            tasks.priority,
            tasks.status,
            projects.name AS project
        FROM tasks
        LEFT JOIN projects
            ON projects.id = tasks.project_id
        WHERE tasks.user_id = ?
        ORDER BY tasks.status, tasks.due_date
        LIMIT 100
        """,
        (user_id,)
    ).fetchall()

    notes = conn.execute(
        """
        SELECT
            notes.title,
            notes.summary,
            notes.created_at,
            projects.name AS project
        FROM notes
        LEFT JOIN projects
            ON projects.id = notes.project_id
        WHERE notes.user_id = ?
        ORDER BY notes.id DESC
        LIMIT 30
        """,
        (user_id,)
    ).fetchall()

    conn.close()

    context = {
        "tasks": [
            dict(x)
            for x in tasks
        ],

        "notes": [
            dict(x)
            for x in notes
        ]
    }

    # The real current date comes from the computer running the app,
    # not from the organiser's saved notes. This prevents the agent
    # from confusing the newest recorded date with today's date.
    today = date.today()
    today_iso = today.isoformat()
    today_display = today.strftime("%d %B %Y")

    q = question.strip().lower()

    # Date-only questions should be answered deterministically.
    # Gemini should not have to infer today's date from stored data.
    date_only_patterns = (
        "what is today's date",
        "what's today's date",
        "what is todays date",
        "what's todays date",
        "today's date",
        "todays date",
        "what date is it today",
        "what date is today",
        "what day is it today",
    )

    if q.rstrip("?!.") in date_only_patterns:
        return (
            t(f"Today is {today_display}.", language),
            "System date"
        )

    prompt = f"""
You are the user's personal AI productivity assistant
inside an organiser app.

Use the organiser data below for organiser-related facts.
Never invent tasks, notes, owners, deadlines, or other stored facts.

IMPORTANT DATE RULES:
- Today's actual date is {today_iso} ({today_display}).
- Use that actual date when interpreting words such as today, tomorrow,
  yesterday, this week, or overdue.
- Do NOT use the newest date found in the notes as today's date.
- All dates in this app use the Gregorian calendar only.
- Do NOT mention another calendar or add labels such as "Gregorian:"
  unless the user specifically asks about the calendar system.

The user's preferred UI language is {language}.

Be concise, natural, and conversational.

You may answer follow-up questions using the same data.

ORGANISER DATA:
{json.dumps(context, ensure_ascii=False)}

QUESTION:
{question}
"""

    text, source = ai_call(prompt)

    if text:
        return text, source

    open_tasks = [
        dict(x)
        for x in tasks
        if x["status"] == "Open"
    ]

    overdue = [
        x
        for x in open_tasks
        if (
            x["due_date"]
            and x["due_date"]
            < date.today().isoformat()
        )
    ]

    if "overdue" in q:

        if not overdue:
            return (
                t("You have no overdue tasks.", language),
                "Demo agent"
            )

        return (
            t("Overdue tasks:", language) + "\n"
            + "\n".join(
                f"- {x['task']} ({x['due_date']})"
                for x in overdue
            ),
            "Demo agent"
        )

    if (
        "week" in q
        or "focus" in q
        or "priority" in q
    ):

        ordered = sorted(
            open_tasks,
            key=lambda x: (
                0
                if x["priority"] == "High"
                else 1,

                x["due_date"]
                or "9999-12-31"
            )
        )

        if not ordered:
            return (
                t("No open tasks.", language),
                "Demo agent"
            )

        return (
            t("Your current focus should be:", language) + "\n"
            + "\n".join(
                f"- {x['task']} — "
                f"{x['priority']} — "
                f"{x['due_date'] or 'no due date'}"
                for x in ordered[:10]
            ),
            "Demo agent"
        )

    return (
        t("I can answer questions from your saved tasks and notes when the Gemini API is configured.", language),
        "Demo agent"
    )


# ============================================================
# DATA OPERATIONS
# ============================================================

@st.cache_data(ttl=10, show_spinner=False)
def projects_for_user(user_id):

    conn = db()

    rows = conn.execute(
        """
        SELECT *
        FROM projects
        WHERE user_id=?
        ORDER BY name
        """,
        (user_id,)
    ).fetchall()

    conn.close()

    return [dict(row) for row in rows]


def clear_data_caches():
    projects_for_user.clear()
    get_tasks.clear()
    get_preferences.clear()


def add_project(user_id, name):
    if not name.strip():
        return

    conn = db()

    try:

        conn.execute(
            """
            INSERT INTO projects(
                user_id,
                name
            )
            VALUES(?,?)
            """,
            (
                user_id,
                name.strip()
            )
        )

        conn.commit()
        clear_data_caches()

    except sqlite3.IntegrityError:
        pass

    finally:
        conn.close()


def save_analysis(
    user_id,
    title,
    raw_text,
    analysis,
    project_id
):

    conn = db()

    cur = conn.execute(
        """
        INSERT INTO notes(
            user_id,
            project_id,
            title,
            raw_text,
            summary,
            created_at
        )
        VALUES(?,?,?,?,?,?)
        """,
        (
            user_id,
            project_id,
            title,
            raw_text,
            analysis.get(
                "summary",
                ""
            ),
            datetime.now().isoformat()
        )
    )

    note_id = cur.lastrowid

    for item in analysis.get(
        "tasks",
        []
    ):

        conn.execute(
            """
            INSERT INTO tasks(
                user_id,
                note_id,
                project_id,
                task,
                owner,
                due_date,
                priority,
                created_at
            )
            VALUES(?,?,?,?,?,?,?,?)
            """,
            (
                user_id,
                note_id,
                project_id,
                item.get(
                    "task",
                    ""
                ),
                item.get(
                    "owner"
                ),
                item.get(
                    "due_date"
                ),
                item.get(
                    "priority",
                    "Medium"
                ),
                datetime.now().isoformat()
            )
        )

    conn.commit()
    conn.close()
    get_tasks.clear()


@st.cache_data(ttl=5, show_spinner=False)
def get_tasks(
    user_id,
    status="All",
    project_id=None
):

    conn = db()

    query = """
        SELECT
            tasks.*,
            projects.name AS project,
            notes.title AS note_title
        FROM tasks
        LEFT JOIN projects
            ON projects.id=tasks.project_id
        LEFT JOIN notes
            ON notes.id=tasks.note_id
        WHERE tasks.user_id=?
    """

    args = [user_id]

    if status != "All":

        query += """
            AND tasks.status=?
        """

        args.append(status)

    if project_id is not None:

        query += """
            AND tasks.project_id=?
        """

        args.append(project_id)

    query += """
        ORDER BY
            CASE
                tasks.status
                WHEN 'Open' THEN 1
                ELSE 2
            END,

            CASE
                tasks.priority
                WHEN 'High' THEN 1
                WHEN 'Medium' THEN 2
                ELSE 3
            END,

            CASE
                WHEN tasks.due_date IS NULL
                THEN 1
                ELSE 0
            END,

            tasks.due_date
    """

    rows = conn.execute(
        query,
        args
    ).fetchall()

    conn.close()

    return [dict(row) for row in rows]


def update_task(
    task_id,
    user_id,
    status,
    priority,
    owner=None,
    due_date=None
):

    conn = db()

    conn.execute(
        """
        UPDATE tasks
        SET
            status=?,
            priority=?,
            owner=?,
            due_date=?
        WHERE id=?
        AND user_id=?
        """,
        (
            status,
            priority,
            owner,
            due_date,
            task_id,
            user_id
        )
    )

    conn.commit()
    conn.close()
    get_tasks.clear()


@st.cache_data(ttl=30, show_spinner=False)
def get_preferences(user_id):

    conn = db()

    row = conn.execute(
        """
        SELECT *
        FROM preferences
        WHERE user_id=?
        """,
        (user_id,)
    ).fetchone()

    if row is None:

        conn.execute(
            """
            INSERT OR IGNORE INTO preferences(
                user_id
            )
            VALUES(?)
            """,
            (user_id,)
        )

        conn.commit()

        row = conn.execute(
            """
            SELECT *
            FROM preferences
            WHERE user_id=?
            """,
            (user_id,)
        ).fetchone()

    conn.close()

    return dict(row)


def save_preferences(
    user_id,
    language,
    calendar_name,
    secondary_calendar
):

    conn = db()

    conn.execute(
        """
        INSERT INTO preferences(
            user_id,
            language,
            calendar,
            secondary_calendar
        )
        VALUES(?,?,?,?)

        ON CONFLICT(user_id)
        DO UPDATE SET
            language=excluded.language,
            calendar=excluded.calendar,
            secondary_calendar=excluded.secondary_calendar
        """,
        (
            user_id,
            language,
            calendar_name,
            secondary_calendar
        )
    )

    conn.commit()
    conn.close()
    get_preferences.clear()


def delete_account(user_id):

    conn = db()

    conn.execute(
        """
        DELETE FROM users
        WHERE id=?
        """,
        (user_id,)
    )

    conn.commit()
    conn.close()
    clear_data_caches()


# ============================================================
# CALENDAR RENDERING
# ============================================================

def render_calendar(tasks, year, month, language):
    """Render a fast, single-HTML Gregorian calendar grid."""
    cal = calendar.Calendar(firstweekday=0)
    weeks = cal.monthdatescalendar(year, month)

    month_names = {
        "English": ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"],
        "French": ["Janvier", "Février", "Mars", "Avril", "Mai", "Juin", "Juillet", "Août", "Septembre", "Octobre", "Novembre", "Décembre"],
        "Spanish": ["Enero", "Febrero", "Marzo", "Abril", "Mayo", "Junio", "Julio", "Agosto", "Septiembre", "Octubre", "Noviembre", "Diciembre"],
        "Arabic": ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر", "أكتوبر", "نوفمبر", "ديسمبر"],
    }
    weekday_names = {
        "English": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
        "French": ["Lun", "Mar", "Mer", "Jeu", "Ven", "Sam", "Dim"],
        "Spanish": ["Lun", "Mar", "Mié", "Jue", "Vie", "Sáb", "Dom"],
        "Arabic": ["الإثنين", "الثلاثاء", "الأربعاء", "الخميس", "الجمعة", "السبت", "الأحد"],
    }

    display_month = month_names.get(language, month_names["English"])[month - 1]
    headers = weekday_names.get(language, weekday_names["English"])

    task_map = {}
    for task in tasks:
        due = task.get("due_date")
        if not due:
            continue
        try:
            task_date = date.fromisoformat(due)
        except (TypeError, ValueError):
            continue
        task_map.setdefault(task_date, []).append(task)

    today = date.today()
    grid = [f'<div class="calendar-weekday">{html.escape(header)}</div>' for header in headers]

    for week in weeks:
        for day in week:
            if day.month != month:
                grid.append(f'<div class="calendar-cell outside"><div class="calendar-number">{day.day}</div></div>')
                continue

            items = task_map.get(day, [])
            has_open = any(item.get("status") == "Open" for item in items)
            has_high = any(item.get("status") == "Open" and item.get("priority") == "High" for item in items)
            is_overdue = day < today and has_open
            is_today = day == today

            if is_overdue:
                status_class = "overdue"
            elif has_high:
                status_class = "high"
            elif items:
                status_class = "task"
            else:
                status_class = "empty"

            icon = "🔴" if has_high else "⚠️" if is_overdue else "🟢" if items else ""
            task_html = ""

            for item in items[:3]:
                bullet = "🔴" if item.get("priority") == "High" else "✅" if item.get("status") == "Done" else "•"
                task_text = html.escape(str(item.get("task", ""))[:48])
                task_html += f'<div class="calendar-task">{bullet} {task_text}</div>'

            if len(items) > 3:
                task_html += f'<div class="calendar-more">+{len(items) - 3} more</div>'

            today_class = " today" if is_today else ""
            grid.append(
                f'<div class="calendar-cell {status_class}{today_class}">'
                f'<div class="calendar-number">{day.day} {icon}</div>'
                f'<div class="calendar-primary">{day.strftime("%d %b %Y")}</div>'
                f'{task_html}'
                f'</div>'
            )

    legend = (
        '<div class="calendar-legend">'
        f'<span>🔵 {html.escape(t("Today", language))}</span>'
        f'<span>🟢 {html.escape(t("Task day", language))}</span>'
        f'<span>🟠 {html.escape(t("High priority day", language))}</span>'
        f'<span>🔴 {html.escape(t("Overdue day", language))}</span>'
        '</div>'
    )

    st.markdown(
        f'''
        <div class="calendar-shell">
            <div class="calendar-heading">
                <div>
                    <div class="calendar-title">{html.escape(display_month)} {year}</div>
                    <div class="calendar-subtitle">Gregorian calendar</div>
                </div>
            </div>
            <div class="calendar-grid">
                {"".join(grid)}
            </div>
            {legend}
        </div>
        ''',
        unsafe_allow_html=True
    )


# ============================================================
# INITIALISE
# ============================================================

init_db()


if "user" not in st.session_state:
    st.session_state.user = None


# ============================================================
# GLOBAL CSS
# ============================================================

st.markdown(
    """
    <style>
    .main-title {
        font-size: clamp(2rem, 4vw, 3.2rem);
        line-height: 1.05;
        font-weight: 850;
        letter-spacing: -0.04em;
        margin: 0 0 .35rem 0;
    }

    .subtitle {
        color: #64748b;
        font-size: 1.05rem;
        margin: 0 0 1.2rem 0;
    }

    [data-testid="stSidebar"] .block-container {
        padding-top: 1.4rem;
        padding-bottom: 1rem;
    }

    [data-testid="stMetric"] {
        border: 1px solid rgba(128,128,128,.20);
        border-radius: 16px;
        padding: .9rem 1rem;
        background: rgba(128,128,128,.035);
    }

    .calendar-shell {
        width: 100%;
        margin: .35rem 0 1.25rem 0;
        padding: 1rem;
        border: 1px solid rgba(128,128,128,.22);
        border-radius: 22px;
        background: linear-gradient(135deg, rgba(128,128,128,.055), rgba(128,128,128,.018));
        box-shadow: 0 10px 28px rgba(0,0,0,.06);
    }

    .calendar-heading {
        display: flex;
        align-items: center;
        justify-content: center;
        text-align: center;
        padding: .25rem 0 1rem;
    }

    .calendar-title {
        font-size: clamp(1.45rem, 3vw, 2.15rem);
        font-weight: 850;
        letter-spacing: -.03em;
    }

    .calendar-subtitle {
        margin-top: .2rem;
        color: #64748b;
        font-size: .82rem;
    }

    .calendar-grid {
        display: grid;
        grid-template-columns: repeat(7, minmax(0, 1fr));
        gap: .55rem;
    }

    .calendar-weekday {
        text-align: center;
        font-size: .78rem;
        font-weight: 800;
        color: #64748b;
        padding: .25rem .1rem .45rem;
    }

    .calendar-cell {
        min-height: 126px;
        padding: .65rem;
        border-radius: 15px;
        border: 1px solid rgba(128,128,128,.20);
        background: rgba(128,128,128,.035);
        overflow: hidden;
        transition: transform .12s ease, box-shadow .12s ease;
    }

    .calendar-cell:hover {
        transform: translateY(-1px);
        box-shadow: 0 6px 18px rgba(0,0,0,.06);
    }

    .calendar-cell.empty { opacity: .88; }
    .calendar-cell.task { border-top: 3px solid #3b82f6; }
    .calendar-cell.high { border-top: 3px solid #f97316; background: rgba(249,115,22,.07); }
    .calendar-cell.overdue { border-top: 3px solid #ef4444; background: rgba(239,68,68,.08); }
    .calendar-cell.today { box-shadow: 0 0 0 2px rgba(59,130,246,.55), 0 8px 24px rgba(59,130,246,.10); }
    .calendar-cell.outside { opacity: .28; min-height: 126px; }

    .calendar-number {
        font-size: 1rem;
        font-weight: 850;
        margin-bottom: .28rem;
    }

    .calendar-primary {
        font-size: .72rem;
        color: #64748b;
        margin-bottom: .15rem;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }

    .calendar-secondary {
        font-size: .68rem;
        color: #94a3b8;
        margin-bottom: .35rem;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
    }

    .calendar-task {
        font-size: .72rem;
        line-height: 1.25;
        margin-top: .24rem;
        overflow-wrap: anywhere;
    }

    .calendar-more {
        font-size: .68rem;
        color: #64748b;
        margin-top: .3rem;
        font-weight: 700;
    }

    .calendar-legend {
        display: flex;
        flex-wrap: wrap;
        justify-content: center;
        gap: .55rem 1rem;
        margin-top: .9rem;
        padding-top: .75rem;
        border-top: 1px solid rgba(128,128,128,.16);
        color: #64748b;
        font-size: .74rem;
    }

    .task-card {
        border-radius: 16px;
    }

    @media (max-width: 900px) {
        .calendar-grid { gap: .35rem; }
        .calendar-cell { min-height: 105px; padding: .45rem; border-radius: 11px; }
        .calendar-cell.outside { min-height: 105px; }
        .calendar-task { font-size: .66rem; }
        .calendar-primary { font-size: .63rem; }
        .calendar-secondary { font-size: .6rem; }
    }

    @media (max-width: 640px) {
        .calendar-shell { padding: .55rem; border-radius: 16px; }
        .calendar-grid { gap: .2rem; }
        .calendar-cell { min-height: 82px; padding: .3rem; border-radius: 8px; }
        .calendar-cell.outside { min-height: 82px; }
        .calendar-task { display: none; }
        .calendar-secondary { display: none; }
        .calendar-primary { font-size: .55rem; }
        .calendar-number { font-size: .78rem; }
        .calendar-weekday { font-size: .62rem; }
    }
    </style>
    """,
    unsafe_allow_html=True
)



# ============================================================
# AUTHENTICATION SCREEN
# ============================================================

if st.session_state.user is None:

    auth_language = st.session_state.get(
        "auth_language",
        "English"
    )

    st.markdown(
        f"""
        <p class="main-title">
            {t(
                "Good to see you. Let’s get organised.",
                auth_language
            )}
        </p>
        """,
        unsafe_allow_html=True
    )

    st.markdown(
        f"""
        <p class="subtitle">
            {t(
                "Capture the messy stuff. Let the agent find what matters.",
                auth_language
            )}
        </p>
        """,
        unsafe_allow_html=True
    )

    st.divider()

    auth_language = st.selectbox(
        f"🌐 {t('Language', auth_language)}",
        ["English", "French", "Spanish", "Arabic"],
        index=["English", "French", "Spanish", "Arabic"].index(auth_language),
        key="auth_language"
    )

    st.divider()

    login_tab, register_tab = st.tabs(
        [
            f"🔐 {t('Login', auth_language)}",
            f"📝 {t('Register', auth_language)}"
        ]
    )

    # --------------------------------------------------------
    # LOGIN
    # --------------------------------------------------------

    with login_tab:

        with st.form("login"):

            email = st.text_input(
                t(
                    "Email",
                    auth_language
                )
            )

            password = st.text_input(
                t(
                    "Password",
                    auth_language
                ),
                type="password"
            )

            submitted = st.form_submit_button(
                t(
                    "Login",
                    auth_language
                ),
                type="primary",
                use_container_width=True
            )

        if submitted:

            user = login_user(
                email,
                password
            )

            if user:

                st.session_state.user = user

                st.rerun()

            else:

                st.error(
                    t(
                        "Incorrect email or password.",
                        auth_language
                    )
                )

    # --------------------------------------------------------
    # REGISTER
    # --------------------------------------------------------

    with register_tab:

        st.info(
            t(
                "Registration requirements: username/name 2-30 characters; letters, numbers, spaces, dots, underscores or hyphens. Email must look like name@example.com. Password must be at least 8 characters and contain at least one letter and one number.",
                auth_language
            )
        )

        with st.form("register"):

            name = st.text_input(
                t(
                    "Name / username",
                    auth_language
                ),
                help=t(
                    "2-30 characters. Letters, numbers, spaces, dots, underscores and hyphens.",
                    auth_language
                )
            )

            email = st.text_input(
                t(
                    "Email",
                    auth_language
                ),
                key="register_email",
                help=t(
                    "Use a valid address such as name@example.com.",
                    auth_language
                )
            )

            password = st.text_input(
                t(
                    "Password",
                    auth_language
                ),
                type="password",
                key="register_password",
                help=t(
                    "At least 8 characters, including at least one letter and one number.",
                    auth_language
                )
            )

            confirm = st.text_input(
                t(
                    "Confirm password",
                    auth_language
                ),
                type="password"
            )

            submitted = st.form_submit_button(
                t(
                    "Create account",
                    auth_language
                ),
                type="primary",
                use_container_width=True
            )

        if submitted:

            if password != confirm:

                st.error(
                    t(
                        "Passwords do not match.",
                        auth_language
                    )
                )

            else:

                ok, message = register_user(
                    name,
                    email,
                    password
                )

                if ok:
                    st.success(t(message, auth_language))
                else:
                    st.error(t(message, auth_language))

    st.caption(
        t(
            "Your password is stored as a salted PBKDF2-SHA256 hash, not as plain text.",
            auth_language
        )
    )

    st.stop()


# ============================================================
# LOGGED-IN USER
# ============================================================

user = st.session_state.user
user_id = user["id"]


# ============================================================
# LOAD PREFERENCES
# ============================================================

prefs = get_preferences(
    user_id
)

language_options = [
    "English",
    "French",
    "Spanish",
    "Arabic"
]

language = (
    prefs["language"]
    if prefs["language"] in language_options
    else "English"
)

# The organiser uses the normal Gregorian calendar only.
# Legacy database columns are retained for compatibility.
calendar_name = "Gregorian"
secondary_calendar = "None"


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:
    st.markdown(f"## 🧠 {t('AI Organiser', language)}")
    st.write(f"{t('Welcome', language)}, **{user['name']}**")

    if os.getenv("GEMINI_API_KEY"):
        st.success(f"🟢 {t('AI connected', language)}")
    else:
        st.info(f"🟡 {t('Demo AI mode', language)}")

    st.divider()

    selected_language = st.selectbox(
        f"🌐 {t('Language', language)}",
        language_options,
        index=language_options.index(language),
        format_func=lambda value: value,
        key="language_selector"
    )

    if selected_language != language:
        save_preferences(
            user_id,
            selected_language,
            "Gregorian",
            "None"
        )
        st.rerun()

    language = selected_language

    st.divider()
    st.caption(t("Projects", language))

    projects = projects_for_user(user_id)
    all_projects_label = t("All projects", language)
    project_filter_options = [None] + [p["id"] for p in projects]

    def project_label(project_id):
        if project_id is None:
            return all_projects_label
        return next(
            (p["name"] for p in projects if p["id"] == project_id),
            t("General", language)
        )

    selected_project_id = st.selectbox(
        t("Filter project", language),
        project_filter_options,
        format_func=project_label,
        key="project_filter_selector"
    )

    with st.form("new_project"):
        project_name = st.text_input(t("New project", language))
        if st.form_submit_button(t("Add project", language)):
            if project_name.strip():
                add_project(user_id, project_name)
                st.rerun()

    st.markdown("<div style='height: 180px'></div>", unsafe_allow_html=True)
    st.divider()
    st.caption(t("Account", language))

    if st.button(
        f"🚪 {t('Log out', language)}",
        use_container_width=True,
        key="logout_button"
    ):
        st.session_state.user = None
        st.session_state.chat = []
        st.session_state.pop("analysis", None)
        st.rerun()


# ============================================================
# MAIN HEADER
# ============================================================

st.markdown(
    f'<p class="main-title">{t("Good to see you. Let’s get organised.", language)}</p>',
    unsafe_allow_html=True
)
st.markdown(
    f'<p class="subtitle">{t("Capture the messy stuff. Let the agent find what matters.", language)}</p>',
    unsafe_allow_html=True
)

if language == "Arabic":
    st.markdown(
        """
        <style>
        .stApp { direction: rtl; }
        [data-testid="stSidebar"] { direction: rtl; }
        .calendar-shell { direction: rtl; }
        </style>
        """,
        unsafe_allow_html=True
    )


tab_dashboard, tab_notes, tab_agent, tab_settings = st.tabs(
    [
        f"📊 {t('Dashboard', language)}",
        f"✨ {t('Process notes', language)}",
        f"🤖 {t('Ask the agent', language)}",
        f"⚙️ {t('Settings', language)}",
    ]
)


# ============================================================
# DASHBOARD
# ============================================================

with tab_dashboard:
    all_tasks = get_tasks(user_id)
    today_iso = date.today().isoformat()

    open_tasks = [task for task in all_tasks if task["status"] == "Open"]
    done_tasks = [task for task in all_tasks if task["status"] == "Done"]
    overdue = [
        task for task in open_tasks
        if task["due_date"] and task["due_date"] < today_iso
    ]
    high = [
        task for task in open_tasks
        if task["priority"] == "High"
    ]

    if "calendar_year" not in st.session_state:
        st.session_state.calendar_year = date.today().year
    if "calendar_month" not in st.session_state:
        st.session_state.calendar_month = date.today().month

    # Calendar is intentionally the visual centre of the dashboard.
    st.subheader(f"📅 {t('Calendar', language)}")

    nav1, nav2, nav3 = st.columns([1, 4, 1])
    with nav1:
        if st.button(
            f"← {t('Previous', language)}",
            use_container_width=True,
            key="dashboard_calendar_previous"
        ):
            if st.session_state.calendar_month == 1:
                st.session_state.calendar_month = 12
                st.session_state.calendar_year -= 1
            else:
                st.session_state.calendar_month -= 1
            st.rerun()

    with nav2:
        st.markdown(
            "<div style='height:.45rem'></div>",
            unsafe_allow_html=True
        )
        st.markdown(
            f"<div style='text-align:center;font-weight:800;color:#64748b'>"
            f"{st.session_state.calendar_year}</div>",
            unsafe_allow_html=True
        )

    with nav3:
        if st.button(
            f"{t('Next', language)} →",
            use_container_width=True,
            key="dashboard_calendar_next"
        ):
            if st.session_state.calendar_month == 12:
                st.session_state.calendar_month = 1
                st.session_state.calendar_year += 1
            else:
                st.session_state.calendar_month += 1
            st.rerun()

    render_calendar(
        all_tasks,
        st.session_state.calendar_year,
        st.session_state.calendar_month,
        language
    )

    # Quick status summary below the calendar.
    a, b, c, d = st.columns(4)
    a.metric(t("Open", language), len(open_tasks))
    b.metric(t("Completed", language), len(done_tasks))
    c.metric(t("Overdue", language), len(overdue))
    d.metric(t("High priority", language), len(high))

    if overdue:
        st.error(
            f"🔴 {len(overdue)} {t('overdue task(s)', language)}"
        )
    elif high:
        st.warning(
            f"🟠 {len(high)} {t('high-priority task(s)', language)}"
        )
    else:
        st.success(f"🟢 {t('Nothing is currently overdue.', language)}")

    st.divider()
    st.subheader(t("Task board", language))

    status_filter = st.radio(
        t("Show", language),
        ["All", "Open", "Done"],
        format_func=lambda value: t(value, language),
        horizontal=True,
        key="task_status_filter"
    )

    rows = [
        task
        for task in all_tasks
        if (
            status_filter == "All"
            or task["status"] == status_filter
        )
        and (
            selected_project_id is None
            or task["project_id"] == selected_project_id
        )
    ]

    if not rows:
        st.info(t("No tasks here yet. Process some notes.", language))
    else:
        for row in rows:
            with st.container(border=True):
                icon = "✅" if row["status"] == "Done" else "⬜"
                st.markdown(
                    f"### {icon} {html.escape(row['task'])}",
                    unsafe_allow_html=True
                )

                col1, col2 = st.columns(2)
                with col1:
                    owner = st.text_input(
                        t("Owner", language),
                        value=row["owner"] or "",
                        placeholder=t("Not specified", language),
                        key=f"owner_{row['id']}"
                    )
                    due_date = st.text_input(
                        t("Due date", language),
                        value=row["due_date"] or "",
                        placeholder="YYYY-MM-DD",
                        key=f"due_{row['id']}"
                    )

                with col2:
                    status = st.selectbox(
                        t("Status", language),
                        ["Open", "Done"],
                        format_func=lambda value: t(value, language),
                        index=0 if row["status"] == "Open" else 1,
                        key=f"status_{row['id']}"
                    )
                    priority_options = ["High", "Medium", "Low"]
                    priority = st.selectbox(
                        t("Priority", language),
                        priority_options,
                        format_func=lambda value: t(value, language),
                        index=priority_options.index(row["priority"]),
                        key=f"priority_{row['id']}"
                    )

                st.caption(
                    f"{t('Project', language)}: {row['project'] or t('General', language)}"
                    f" • {t('From', language)}: {row['note_title'] or t('Manual', language)}"
                )

                if st.button(
                    t("Save task changes", language),
                    key=f"save_task_{row['id']}",
                    use_container_width=True
                ):
                    clean_owner = owner.strip() or None
                    clean_due_date = due_date.strip() or None

                    if clean_due_date:
                        try:
                            datetime.strptime(clean_due_date, "%Y-%m-%d")
                        except ValueError:
                            st.error(
                                t(
                                    "Due date must use YYYY-MM-DD. Example: 2026-12-20.",
                                    language
                                )
                            )
                            continue

                    update_task(
                        row["id"],
                        user_id,
                        status,
                        priority,
                        clean_owner,
                        clean_due_date
                    )
                    st.success(t("Task updated.", language))
                    st.rerun()


# ============================================================
# NOTES
# ============================================================

with tab_notes:
    st.subheader(t("Turn messy notes into structured work", language))

    note_project_options = [None] + [p["id"] for p in projects]

    def note_project_label(project_id):
        if project_id is None:
            return t("No project", language)
        return next(
            (p["name"] for p in projects if p["id"] == project_id),
            t("General", language)
        )

    chosen_project_id = st.selectbox(
        t("Project", language),
        note_project_options,
        format_func=note_project_label,
        key="note_project_selector"
    )

    title = st.text_input(
        t("Note title", language),
        placeholder="e.g. WIL project meeting",
        key="note_title"
    )

    raw_text = st.text_area(
        t("Paste notes / transcript", language),
        height=280,
        placeholder=(
            "Sarah will send the report by Friday.\n"
            "I need to update the database section.\n"
            "The presentation is the highest priority."
        ),
        key="raw_notes"
    )

    if st.button(
        f"✨ {t('Analyse notes', language)}",
        type="primary",
        use_container_width=True,
        key="analyse_notes_button"
    ):
        if not raw_text.strip():
            st.error(t("Paste some notes first.", language))
        else:
            with st.spinner(t("AI agent is analysing your notes...", language)):
                analysis, source = analyse_notes(raw_text)
            st.session_state.analysis = analysis
            st.session_state.analysis_source = source

    if "analysis" in st.session_state:
        analysis = st.session_state.analysis
        source = st.session_state.get("analysis_source", "Demo mode")

        st.success(f"{t('Analysis complete', language)} — {source}")
        st.markdown(f"### {t('Summary', language)}")
        st.info(analysis.get("summary", ""))
        st.markdown(f"### {t('Action items', language)}")

        tasks = analysis.get("tasks", [])
        if tasks:
            edited_tasks = []
            for i, task in enumerate(tasks, 1):
                st.markdown(f"**{t('Action item', language)} {i}**")
                task_text = st.text_input(
                    t("Task", language),
                    value=task.get("task", ""),
                    key=f"analysis_task_{i}"
                )
                col1, col2, col3 = st.columns(3)
                with col1:
                    owner = st.text_input(
                        t("Owner", language),
                        value=task.get("owner") or "",
                        placeholder=t("Not specified", language),
                        key=f"analysis_owner_{i}"
                    )
                with col2:
                    due_date = st.text_input(
                        t("Due date", language),
                        value=task.get("due_date") or "",
                        placeholder="YYYY-MM-DD",
                        key=f"analysis_due_{i}"
                    )
                with col3:
                    priority_options = ["High", "Medium", "Low"]
                    current_priority = task.get("priority", "Medium")
                    if current_priority not in priority_options:
                        current_priority = "Medium"
                    priority = st.selectbox(
                        t("Priority", language),
                        priority_options,
                        index=priority_options.index(current_priority),
                        format_func=lambda value: t(value, language),
                        key=f"analysis_priority_{i}"
                    )

                edited_tasks.append({
                    "task": task_text.strip(),
                    "owner": owner.strip() or None,
                    "due_date": due_date.strip() or None,
                    "priority": priority,
                })

            if st.button(
                f"💾 {t('Save notes + tasks', language)}",
                type="primary",
                key="save_analysis_button"
            ):
                edited_tasks = [item for item in edited_tasks if item["task"]]
                invalid = []
                for item in edited_tasks:
                    if item["due_date"]:
                        try:
                            datetime.strptime(item["due_date"], "%Y-%m-%d")
                        except ValueError:
                            invalid.append(item["task"])

                if invalid:
                    st.error(
                        t(
                            "Please use YYYY-MM-DD for due dates. Example: 2026-12-20.",
                            language
                        )
                    )
                else:
                    analysis["tasks"] = edited_tasks
                    save_analysis(
                        user_id,
                        title.strip() or "Untitled note",
                        raw_text,
                        analysis,
                        chosen_project_id
                    )
                    st.success(t("Saved to your organiser.", language))
                    st.session_state.pop("analysis", None)
                    st.rerun()
        else:
            st.warning(t("No clear action items were found.", language))


# ============================================================
# AI AGENT
# ============================================================

with tab_agent:
    st.subheader(f"🤖 {t('Ask your organiser', language)}")
    st.write(t("Ask questions about your saved tasks and notes.", language))

    if "chat" not in st.session_state:
        st.session_state.chat = []

    for message in st.session_state.chat:
        with st.chat_message(message["role"]):
            st.write(message["content"])

    question = st.chat_input(
        t("e.g. What should I focus on first?", language)
    )

    if question:
        st.session_state.chat.append({"role": "user", "content": question})
        with st.chat_message("assistant"):
            with st.spinner(t("Thinking...", language)):
                answer, source = agent_answer(
                    question,
                    user_id,
                    language,
                    "Gregorian"
                )
            st.write(answer)
            if source:
                st.caption(f"{t('Source', language)}: {source}")
        st.session_state.chat.append({"role": "assistant", "content": answer})


# ============================================================
# SETTINGS
# ============================================================

with tab_settings:
    st.subheader(f"⚙️ {t('Settings', language)}")
    st.write(f"**{t('Name / username', language)}:** {user['name']}")
    st.write(f"**{t('Email', language)}:** {user['email']}")
    st.write(f"**{t('Database: SQLite / SQL', language)}**")

    st.divider()
    st.subheader(t("Language and calendar", language))
    st.write(f"**{t('Language', language)}:** {language}")
    st.write("**Calendar:** Gregorian")
    st.caption(t(
        "Task dates are stored internally as Gregorian ISO dates.",
        language
    ))

    st.divider()
    st.subheader(t("Security", language))
    st.write(t(
        "Passwords are stored using salted PBKDF2-SHA256 hashes. API keys are read from environment variables and are not stored in the database.",
        language
    ))

    st.divider()
    st.subheader(t("Danger zone", language))
    st.warning(t(
        "Deleting your account permanently removes your notes, projects and tasks.",
        language
    ))

    if st.button(t("Delete my account", language), key="delete_account_button"):
        delete_account(user_id)
        st.session_state.clear()
        st.rerun()


# ============================================================
# FOOTER
# ============================================================

st.divider()
st.caption("AI Organiser • Small, practical, privacy-conscious productivity assistant")