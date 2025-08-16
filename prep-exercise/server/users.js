

import newDatabase from "./database.js";
import jwt from "jsonwebtoken";
import  {JWT_SECRET}  from "./config.js";
import { hash, compare } from "bcrypt";


// Change this boolean to true if you wish to keep your
// users between restart of your application
const isPersistent = false;
const database = newDatabase({ isPersistent });
const users = [];


// -------------------- Register a new user --------------------
export const register = async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: "Username and password are required" });
    }

    // Hash the password
    const hashedPassword = await hash(password, 12);

    // Create and save new user
    const newUser = database.create({ username, password: hashedPassword });
    users.push(newUser);
    res.status(201).json({ id: newUser.id, username: newUser.username });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Something went wrong, please try again" });
  }
};

// -------------------- Login a user --------------------
export const login = async (req, res) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res
        .status(400)
        .json({ message: "Username and password are required" });
    }

    // Find the user in the database
    const user = users.find((user) => user.username === username);

    if (!user) {
      return res.status(401).json({ message: "No user found" });
    }

    // Compare passwords
    const isMatch = await compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: "Invalid password" });
    }

    // Create JWT token
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "1h" });
    res.status(200).json({ token });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Login failed" });
  }
};
// -------------------- Middleware to authenticate --------------------
const authenticate = (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Token required" });
  }

  const token = authHeader.split(" ")[1];

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(401).json({ message: "Invalid token" });

    req.user = user; // attach decoded user info to request
    next();
  });
};
// -------------------- Get user profile --------------------
export const getProfile = (req, res) => {
  const userId = req.user.id;
  const user = database.getById(userId);

  if (!user) return res.status(404).json({ message: "User not found" });

  return res.json({ id: user.id, username: user.username });
};

// -------------------- Logout --------------------
export const logout = (req, res) => {
  return res.status(200).json({ message: "Successfully logged out" });
};
export default authenticate;

// You can also create helper functions in this file to help you implement logic
// inside middlewares


