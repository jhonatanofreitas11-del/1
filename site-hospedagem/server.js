const express = require("express");
const cors = require("cors");
const path = require("path");

require("./src/db");
const adminRoutes = require("./src/routes/admin");
const v1Routes = require("./src/routes/v1");

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", true);
app.use(cors());
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

app.use("/api/admin", adminRoutes);
app.use("/api/v1", v1Routes);

app.get("/health", (_req, res) => {
  res.json({ success: true, message: "Online" });
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`[KeyAuth PT-BR] Painel e API rodando na porta ${PORT}`);
});
