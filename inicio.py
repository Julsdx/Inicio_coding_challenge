from flask import Flask, request, session, redirect, url_for, render_template_string
import mysql.connector
import bcrypt
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = 'f7d6a9e8b4c13f52a1e9d08b7c4f0e23'  #pasa porque no es proyecto q se subira a hosting


def conectar():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",  
        database="inicios"
    )


@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if request.method == 'POST':
        email = request.form['email']
        contra = request.form['contra']
        nombre_completo = request.form['nombre_completo']

     
        if len(nombre_completo) < 5:
            return "El nombre debe tener al menos 5 caracteres."
        if len(contra) < 8 or not any(c.isdigit() for c in contra) or not any(c.isalpha() for c in contra):
            return "La contraseña debe tener al menos 8 caracteres e incluir letras y números."

        conexion = conectar()
        cursor = conexion.cursor()

        
        cursor.execute("SELECT email FROM usuarios WHERE email = %s", (email,))
        if cursor.fetchone():
            return "El correo ya está registrado."

       
        hashed = bcrypt.hashpw(contra.encode('utf-8'), bcrypt.gensalt())

        
        cursor.execute(
            "INSERT INTO usuarios (email, contra, nombre_completo) VALUES (%s, %s, %s)",
            (email, hashed, nombre_completo)
        )
        conexion.commit()
        conexion.close()

        return "Registro exitoso. ¡Ya puedes iniciar sesión!"

    return '''
    <h2>Registro</h2>
    <form method="post">
        Correo: <input type="email" name="email" required><br>
        Nombre completo: <input type="text" name="nombre_completo" required><br>
        Contraseña: <input type="password" name="contra" required><br>
        <button type="submit">Registrar</button>
    </form>
    <a href="/">¿Ya tienes cuenta? Inicia sesión aquí</a>
    '''

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        contra = request.form['contra']

        conexion = conectar()
        cursor = conexion.cursor(dictionary=True)
        cursor.execute("SELECT * FROM usuarios WHERE email = %s", (email,))
        usuario = cursor.fetchone()

        if not usuario:
            return "Correo no registrado."

      
        if usuario['bloqueado'] and usuario['bloqueado'] > datetime.now():
            tiempo_restante = usuario['bloqueado'] - datetime.now()
            minutos = int(tiempo_restante.total_seconds() // 60)
            return f"Cuenta bloqueada. Intenta en {minutos} minutos."

        
        if bcrypt.checkpw(contra.encode('utf-8'), usuario['contra'].encode('utf-8')):
            cursor.execute("UPDATE usuarios SET intentos = 0, bloqueado = NULL, sesion_activa = 1, ultima_actividad = NOW() WHERE email = %s", (email,))
            conexion.commit()
            conexion.close()

            session['usuario'] = usuario['nombre_completo']
            session['email'] = email
            session['ultima_actividad'] = datetime.now().timestamp()

            return redirect(url_for('bienvenida'))
        else:
            intentos = usuario['intentos'] + 1
            if intentos >= 3:
                bloqueado_hasta = datetime.now() + timedelta(hours=2)
                cursor.execute("UPDATE usuarios SET intentos = %s, bloqueado = %s WHERE email = %s", (intentos, bloqueado_hasta, email))
                mensaje = "Demasiados intentos. Usuario bloqueado por 2 horas."
            else:
                cursor.execute("UPDATE usuarios SET intentos = %s WHERE email = %s", (intentos, email))
                mensaje = f"Contraseña incorrecta. Intento {intentos}/3."
            conexion.commit()
            conexion.close()
            return mensaje

    return '''
    <h2>Iniciar Sesión</h2>
    <form method="post">
        Correo: <input type="email" name="email" required><br>
        Contraseña: <input type="password" name="contra" required><br>
        <button type="submit">Entrar</button>
    </form>
    '''

@app.route('/bienvenida')
def bienvenida():
    if 'usuario' not in session:
        return redirect(url_for('login'))

    if datetime.now().timestamp() - session.get('ultima_actividad', 0) > 15 * 60:
        return redirect(url_for('logout'))

    session['ultima_actividad'] = datetime.now().timestamp()
    nombre = session['usuario']
    return render_template_string(f'''
        <h2>Bienvenido {nombre}!</h2>
        <p>Para cerrar sesión, haz clic <a href="/logout">aquí</a>.</p>
    ''')

@app.route('/logout')
def logout():
    if 'email' in session:
        conexion = conectar()
        cursor = conexion.cursor()
        cursor.execute("UPDATE usuarios SET sesion_activa = 0 WHERE email = %s", (session['email'],))
        conexion.commit()
        conexion.close()
    session.clear()
    return "Sesión cerrada. <a href='/login'>Volver al inicio</a>"

@app.route('/')
def inicio():
    return '<h1>Bienvenid@</h1><a href="/registro">Registro</a> | <a href="/login">Login</a>'

if __name__ == '__main__':
    app.run(debug=True)
