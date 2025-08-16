import express from "express";
import authenticate, { register, login, getProfile, logout } from "./users.js";

let app = express();

app.use(express.json());

app.post("/auth/register", register);
app.post("/auth/login", login);
app.get("/auth/profile", authenticate, getProfile);
app.post("/auth/logout", authenticate, logout);

// Serve the front-end application from the `client` folder
app.use(express.static("client"));

app.listen(3000, () => {
  console.log("Server is running on port 3000");
});
