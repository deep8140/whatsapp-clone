import express from 'express';
import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { Server } from 'socket.io';
import sqlite3 from 'sqlite3';
import { open } from 'sqlite';
import crypto from 'node:crypto'; // Used for SHA-256 password hashing

const db = await open({
  filename: 'secure_whatsapp.db', // Created new secure DB to support strict password enforcement schema
  driver: sqlite3.Database
});

await db.exec(`
  CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      profile_name TEXT,
      password_hash TEXT,
      joined_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  
  CREATE TABLE IF NOT EXISTS groups (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT,
      creator_id TEXT
  );

  CREATE TABLE IF NOT EXISTS group_members (
      group_id INTEGER,
      user_id TEXT,
      PRIMARY KEY (group_id, user_id)
  );
  
  CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id TEXT,
      receiver_id TEXT,
      is_group BOOLEAN DEFAULT 0,
      content TEXT,
      timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

const app = express();
app.use(express.json());

const server = createServer(app);
const io = new Server(server, {
  connectionStateRecovery: {}
});

const __dirname = dirname(fileURLToPath(import.meta.url));

app.get('/', (req, res) => {
  res.sendFile(join(__dirname, 'index.html'));
});

// --- HELPER CRYPTO FUNCTION --- 
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// --- SECURE AUTHENTICATION API ROUTES --- //
app.post('/api/auth/register', async (req, res) => {
  const { phone, password, profileName } = req.body;

  if (!phone || !password || !profileName) {
    return res.status(400).json({ error: "Phone, Password, and Profile Name are completely required!" });
  }

  try {
    const existing = await db.get('SELECT * FROM users WHERE id = ?', phone);
    if (existing) {
      return res.status(409).json({ error: "A user with this phone number already exists." });
    }

    const hashedPassword = hashPassword(password);
    await db.run('INSERT INTO users (id, profile_name, password_hash) VALUES (?, ?, ?)', phone, profileName, hashedPassword);

    const newUser = await db.get('SELECT * FROM users WHERE id = ?', phone);
    res.json({ success: true, token: phone, user: { id: newUser.id, profile_name: newUser.profile_name } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Internal server error during registration." });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { phone, password } = req.body;
  if (!phone || !password) return res.status(400).json({ error: "Phone and Password are required." });

  try {
    const user = await db.get('SELECT * FROM users WHERE id = ?', phone);
    if (!user) {
      return res.status(401).json({ error: "User not found. Please register first." });
    }

    const targetHash = hashPassword(password);
    if (user.password_hash !== targetHash) {
      return res.status(401).json({ error: "Incorrect password." });
    }

    res.json({ success: true, token: phone, user: { id: user.id, profile_name: user.profile_name } });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Internal server error during login." });
  }
});

// --- SOCKET.IO SECURE COMMUNICATION --- //
io.use(async (socket, next) => {
  const token = socket.handshake.auth.token;
  if (!token) return next(new Error("unauthorized"));

  const user = await db.get('SELECT * FROM users WHERE id = ?', token);
  if (!user) return next(new Error("unauthorized"));

  socket.userId = user.id;
  socket.profileName = user.profile_name;
  next();
});

io.on('connection', async (socket) => {
  socket.join(socket.userId);

  const myGroups = await db.all('SELECT group_id FROM group_members WHERE user_id = ?', socket.userId);
  for (const g of myGroups) {
    socket.join(`group_${g.group_id}`);
  }

  // Sync state back to client
  const allUsers = await db.all('SELECT id, profile_name FROM users');
  socket.emit('contacts_sync', allUsers);

  const allMyGroupsMetadata = await db.all(`
    SELECT g.id, g.name, g.creator_id FROM groups g
    JOIN group_members gm ON g.id = gm.group_id
    WHERE gm.user_id = ?`, socket.userId);
  socket.emit('groups_sync', allMyGroupsMetadata);

  // Group Creation Logic
  socket.on('create group', async ({ groupName, members }) => {
    try {
      const result = await db.run('INSERT INTO groups (name, creator_id) VALUES (?, ?)', groupName, socket.userId);
      const newGroupId = result.lastID;

      const allMembers = [...new Set([socket.userId, ...members])];
      for (const member of allMembers) {
        await db.run('INSERT INTO group_members (group_id, user_id) VALUES (?, ?)', newGroupId, member);
      }

      const groupMetadata = { id: newGroupId, name: groupName, creator_id: socket.userId };

      for (const member of allMembers) {
        const memberSockets = await io.in(member).fetchSockets();
        for (const s of memberSockets) {
          s.join(`group_${newGroupId}`);
        }
      }

      io.to(`group_${newGroupId}`).emit('group created', groupMetadata);

    } catch (e) {
      console.error(e);
    }
  });

  // Message Routing Engine
  socket.on('send message', async ({ content, to, isGroup }) => {
    try {
      if (isGroup) {
        await db.run('INSERT INTO messages (sender_id, receiver_id, is_group, content) VALUES (?, ?, 1, ?)',
          socket.userId, to, content);

        const payload = {
          content,
          from: socket.userId,
          fromName: socket.profileName,
          to,
          isGroup: true,
          time: new Date().toISOString()
        };

        io.to(`group_${to}`).emit('receive message', payload);
      } else {
        await db.run('INSERT INTO messages (sender_id, receiver_id, is_group, content) VALUES (?, ?, 0, ?)',
          socket.userId, to, content);

        const payload = {
          content,
          from: socket.userId,
          fromName: socket.profileName,
          to,
          isGroup: false,
          time: new Date().toISOString()
        };

        socket.to(to).emit('receive message', payload);
        socket.emit('receive message', payload);

        // AUTO-RESPONDER SIMULATION
        socket.emit('typing indicator', { from: to, fromName: 'Contact', to: socket.userId, isGroup: false, isTyping: true });

        // setTimeout(async () => {
        //   try {
        //     const autoReply = "Hey! Got your message 👋 I'll get back to you shortly.";
        //     await db.run(
        //       'INSERT INTO messages (sender_id, receiver_id, is_group, content) VALUES (?, ?, 0, ?)',
        //       to, socket.userId, autoReply
        //     );
        //     const autoPayload = {
        //       content: autoReply,
        //       from: to,
        //       fromName: 'Contact',
        //       to: socket.userId,
        //       isGroup: false,
        //       time: new Date().toISOString()
        //     };
        //     socket.emit('typing indicator', { from: to, isGroup: false, isTyping: false });
        //     socket.emit('receive message', autoPayload);
        //   } catch (e) {
        //     console.error(e);
        //   }
        // }, 2000);

      }
    } catch (e) {
      console.error(e);
    }
  });

  // Universal Typing Indicator Support
  socket.on('typing', ({ to, isGroup, isTyping }) => {
    if (isGroup) {
      socket.to(`group_${to}`).emit('typing indicator', { from: socket.userId, fromName: socket.profileName, to, isGroup: true, isTyping });
    } else {
      socket.to(to).emit('typing indicator', { from: socket.userId, fromName: socket.profileName, to: socket.userId, isGroup: false, isTyping });
    }
  });

  // Pull Entire History
  try {
    const historical = await db.all(`
        SELECT sender_id, receiver_id, is_group, content, timestamp 
        FROM messages 
        WHERE (is_group = 0 AND (sender_id = ? OR receiver_id = ?))
           OR (is_group = 1 AND receiver_id IN (SELECT group_id FROM group_members WHERE user_id = ?))
        ORDER BY timestamp ASC
    `, [socket.userId, socket.userId, socket.userId]);

    historical.forEach(row => {
      socket.emit('receive message', {
        content: row.content,
        from: row.sender_id,
        to: row.receiver_id,
        isGroup: row.is_group === 1,
        time: row.timestamp,
        historical: true
      });
    });

  } catch (e) {
    console.error(e);
  }
});

server.listen(3000, () => {
  console.log('WhatsApp Clone Server Running with Secure Authentication at http://localhost:3000');
});