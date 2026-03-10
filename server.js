// server.js
const express = require("express");
const mongoose = require("mongoose");
const bodyParser = require("body-parser");
const cors = require("cors");
const session = require("express-session");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const bcrypt = require("bcryptjs"); // ← para hash de senhas
const path = require("path");

const app = express();
const PORT = 3000;

// Middlewares
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(cors());

// Serve arquivos estáticos (CSS, JS, imagens, HTMLs) da pasta public
// ESSA LINHA DEVE VIR ANTES de qualquer rota dinâmica
app.use(express.static(path.join(__dirname, "public")));

// Sessão
app.use(
  session({
    secret: "minhasecreta123", // mude para algo forte em produção
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false } // mude para true se usar HTTPS
  })
);

// Passport
app.use(passport.initialize());
app.use(passport.session());

// Conexão MongoDB
mongoose
  .connect("mongodb://127.0.0.1:27017/mstech")
  .then(() => console.log("Conectado ao MongoDB!"))
  .catch((err) => console.error("Erro ao conectar:", err));

// Modelo de Usuário (com senha hasheada)
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: String, // será hasheada
  googleId: String, // opcional para Google
});

const User = mongoose.model("User", userSchema);

// Passport serialize/deserialize (usa ID do usuário)
passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const user = await User.findById(id);
    done(null, user);
  } catch (err) {
    done(err);
  }
});

// Estratégia Google OAuth
passport.use(
  new GoogleStrategy(
    {
      clientID: "SEU_CLIENT_ID_AQUI",      // ← coloque o real
      clientSecret: "SEU_CLIENT_SECRET_AQUI", // ← coloque o real
      callbackURL: "http://localhost:3000/auth/google/callback",
    },
    async (accessToken, refreshToken, profile, done) => {
      try {
        let user = await User.findOne({ googleId: profile.id });
        if (!user) {
          user = await User.findOne({ email: profile.emails[0].value });
          if (user) {
            user.googleId = profile.id;
            await user.save();
          } else {
            user = new User({
              googleId: profile.id,
              name: profile.displayName,
              email: profile.emails[0].value,
            });
            await user.save();
          }
        }
        return done(null, user);
      } catch (err) {
        return done(err);
      }
    }
  )
);

// Middleware de autenticação
function requireLogin(req, res, next) {
  if (req.isAuthenticated() || req.session.user) { // suporta Passport e sessão manual
    return next();
  }
  res.redirect("/login.html");
}

// Protege todas as rotas .html (exceto login/register/forgot)
app.use((req, res, next) => {
  if (req.path.endsWith(".html") && 
      req.path !== "/login.html" && 
      req.path !== "/register.html" && 
      req.path !== "/forgotPassword.html") {
    return requireLogin(req, res, next);
  }
  next();
});

// Rotas Google
app.get(
  "/auth/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);

app.get(
  "/auth/google/callback",
  passport.authenticate("google", { failureRedirect: "/login.html" }),
  (req, res) => {
    req.session.user = req.user; // compatibilidade com código antigo
    res.redirect("/dashboard.html");
  }
);

// Registro (com hash de senha)
app.post("/register", async (req, res) => {
  const { name, email, password } = req.body;
  
  if (!name || !email || !password) {
    return res.status(400).send("Preencha todos os campos");
  }

  const existing = await User.findOne({ email });
  if (existing) {
    return res.status(400).send("Usuário já existe com este email");
  }

  const hashedPassword = await bcrypt.hash(password, 10);
  const user = new User({ name, email, password: hashedPassword });
  await user.save();

  req.login(user, (err) => { // Passport login
    if (err) return res.status(500).send("Erro ao logar");
    res.redirect("/dashboard.html");
  });
});

// Login local (com bcrypt.compare)
app.post("/login", async (req, res, next) => {
  const { email, password } = req.body;
  const user = await User.findOne({ email });

  if (!user) {
    return res.status(401).send("Email ou senha incorretos");
  }

  const match = await bcrypt.compare(password, user.password);
  if (!match) {
    return res.status(401).send("Email ou senha incorretos");
  }

  req.login(user, (err) => {
    if (err) return res.status(500).send("Erro ao logar");
    res.redirect("/dashboard.html");
  });
});

// Logout
app.get("/logout", (req, res) => {
  req.logout((err) => {
    if (err) console.error(err);
    req.session.destroy(() => {
      res.redirect("/login.html");
    });
  });
});

// Rota raiz (redireciona para dashboard se logado, senão para login)
app.get("/", (req, res) => {
  if (req.isAuthenticated() || req.session.user) {
    return res.redirect("/dashboard.html");
  }
  res.redirect("/login.html");
});

// Iniciar servidor
app.listen(PORT, () => {
  console.log(`Servidor rodando em http://localhost:${PORT}`);
});