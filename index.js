// server.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { MongoClient } = require('mongodb');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');


const app = express();
const router = express.Router();
const PORT = process.env.PORT || 3001;

// MongoDB Configuration
const MONGODB_URI = 'mongodb+srv://fayaz5123443215:1D3dlHJIEcJAtJA0@cluster0.csazv9q.mongodb.net/biggbosstelugus';
const DB_NAME = 'biggbosstelugus';
const COLLECTION_NAME = 'messages';
const USERS_COLLECTION = 'users';

// JWT Secret
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error("❌ JWT_SECRET missing in .env");
  process.exit(1);
}

// Create logs directory
const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) {
  fs.mkdirSync(logsDir);
}

// Logger utility (now safe because logsDir exists)
const logger = {
  logFile: path.join(logsDir, `app-${new Date().toISOString().split('T')[0]}.json`),
  logs: [],
  write(level, message, data = {}) {
    const logEntry = { timestamp: new Date().toISOString(), level, message, ...data };
    this.logs.push(logEntry);
    try {
      fs.appendFileSync(this.logFile, JSON.stringify(logEntry) + '\n', 'utf8');
    } catch (err) {
      // don't crash on logging failure
      console.error('Failed to write log file:', err && err.message);
    }
    console.log(`[${level}] ${message}`, data);
  },
  info(message, data) { this.write('INFO', message, data); },
  error(message, data) { this.write('ERROR', message, data); },
  warn(message, data) { this.write('WARN', message, data); },
  success(message, data) { this.write('SUCCESS', message, data); }
};


// ===============================
// ✅ Universal CORS Configuration
// ===============================

// ===============================
// CORS, applied early (global) + safe preflight fallback
// ===============================
const allowedOrigins = [
  'http://localhost:3000',
  'http://127.0.0.1:8080',
  'http://localhost:8080',
  'https://www.latestnews24x7.com',
  'https://latestnews24x7.com',
  'http://www.latestnews24x7.com',
  'http://latestnews24x7.com',
];

const corsOptions = {
  origin: function (origin, callback) {
    if (!origin) return callback(null, true); // allow tools, mobile apps
    if (allowedOrigins.includes(origin) || /\.latestnews24x7\.com$/i.test(origin)) {
      return callback(null, true);
    }
    logger.warn('🚫 CORS Blocked', { origin });
    return callback(new Error('Not allowed by CORS'));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Authorization',
    'x-admin-password',
    'Accept',
    'Origin',
    'X-Requested-With',
  ],
  optionsSuccessStatus: 200,
};

app.use(cors(corsOptions));

// Extra safety: respond to OPTIONS early (avoid hitting auth)
app.options('*', (req, res) => {
  // If cors middleware set headers, they will be present; otherwise set permissive safe headers:
  res.header('Access-Control-Allow-Origin', req.headers.origin || allowedOrigins[0]);
  res.header('Access-Control-Allow-Credentials', 'true');
  res.header('Access-Control-Allow-Methods', 'GET,POST,PUT,DELETE,OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type,Authorization,x-admin-password,Accept,Origin,X-Requested-With');
  return res.sendStatus(200);
});

logger.info('✅ CORS middleware initialized', { allowedOrigins });



// Middleware
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb', extended: true }));

// Request logging middleware
app.use((req, res, next) => {
  const start = Date.now();
  
  res.on('finish', () => {
    const duration = Date.now() - start;
    logger.info('HTTP Request', {
      method: req.method,
      path: req.path,
      status: res.statusCode,
      duration: `${duration}ms`,
      ip: req.ip
    });
  });
  
  next();
});

// MongoDB Connection
let db;
let messagesCollection;
let usersCollection;

async function connectToMongoDB() {
  try {
    const client = new MongoClient(MONGODB_URI, {
      useNewUrlParser: true,
      useUnifiedTopology: true,
    });
    
    await client.connect();
    db = client.db(DB_NAME);
    messagesCollection = db.collection(COLLECTION_NAME);
    usersCollection = db.collection(USERS_COLLECTION);
    
    // Create indexes
    await messagesCollection.createIndex({ timestamp: -1 });
    await usersCollection.createIndex({ username: 1 }, { unique: true });
    
    logger.success('Connected to MongoDB', { database: DB_NAME });
  } catch (error) {
    logger.error('MongoDB connection error', { error: error.message });
    process.exit(1);
  }
}

// Authentication Middleware
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    logger.warn('No token provided', { ip: req.ip, path: req.path });
    return res.status(401).json({ error: 'Authentication required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      logger.warn('Invalid token', { ip: req.ip, error: err.message });
      return res.status(403).json({ error: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// Encryption configuration
const ENCRYPTION_KEY = process.env.ENCRYPTION_KEY || crypto.randomBytes(32).toString('hex');
const ALGORITHM = 'aes-256-gcm';

// Encryption functions
function encrypt(text) {
  const iv = crypto.randomBytes(16);
  const key = Buffer.from(ENCRYPTION_KEY, 'hex');
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  
  let encrypted = cipher.update(text, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  
  const authTag = cipher.getAuthTag();
  
  return {
    encrypted,
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex')
  };
}

function decrypt(encrypted, ivHex, authTagHex) {
  try {
    const key = Buffer.from(ENCRYPTION_KEY, 'hex');
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    
    return decrypted;
  } catch (error) {
    logger.error('Decryption error', { error: error.message });
    return null;
  }
}

// ============================================
// AUTHENTICATION ROUTES
// ============================================

// Login endpoint
router.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    logger.warn('Login attempt with missing credentials', { username });
    return res.status(400).json({ error: 'Username and password required' });
  }

  try {
    // Find user
    const user = await usersCollection.findOne({ username });

    if (!user) {
      logger.warn('Login failed - user not found', { username });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Verify password
    const validPassword = await bcrypt.compare(password, user.password);

    if (!validPassword) {
      logger.warn('Login failed - invalid password', { username });
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    // Generate JWT token
    const token = jwt.sign(
      { username: user.username, userId: user._id },
      JWT_SECRET,
      { expiresIn: '48h' }
    );

    logger.success('User logged in', { username });
    res.json({ token, username: user.username });
  } catch (error) {
    logger.error('Login error', { error: error.message, username });
    res.status(500).json({ error: 'Login failed' });
  }
});

// Register endpoint (optional - for creating new users)
router.post('/register', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  try {
    // Check if user exists
    const existingUser = await usersCollection.findOne({ username });

    if (existingUser) {
      logger.warn('Registration failed - user exists', { username });
      return res.status(409).json({ error: 'Username already exists' });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const result = await usersCollection.insertOne({
      username,
      password: hashedPassword,
      createdAt: new Date()
    });

    logger.success('User registered', { username });
    res.status(201).json({ message: 'User registered successfully', userId: result.insertedId });
  } catch (error) {
    logger.error('Registration error', { error: error.message, username });
    res.status(500).json({ error: 'Registration failed' });
  }
});

// ============================================
// MESSAGE ROUTES (Protected)
// ============================================

// Get all messages (safe, per-message decryption, pagination)
// Get all messages (safe, per-message decryption, pagination)
router.get('/messages', authenticateToken, async (req, res) => {
  try {
    // Pagination support
    const rawLimit = parseInt(req.query.limit, 10) || 200;
    const rawSkip  = parseInt(req.query.skip, 10) || 0;
    const LIMIT_MAX = 1000;
    const limit = Math.min(Math.max(1, rawLimit), LIMIT_MAX);
    const skip = Math.max(0, rawSkip);

    // Fetch from DB
    const cursor = messagesCollection
      .find({})
      .sort({ timestamp: 1 })
      .skip(skip)
      .limit(limit);

    const messages = await cursor.toArray();

    // Decrypt each message safely and independently
    const decryptedMessages = messages.map((msg) => {
      let username = null;
      let messageText = null;
      let attachments = [];
      let decryptionFailed = false;
    
      try {
        // 🔹 Username decryption
        if (msg.username && msg.username_iv && msg.username_authTag) {
          const decUsername = decrypt(
            msg.username,
            msg.username_iv,
            msg.username_authTag
          );
          username = decUsername !== null ? decUsername : null;
        }
      } catch (e) {
        decryptionFailed = true;
        logger.warn('Username decryption failed', { messageId: msg._id, error: e.message });
      }
    
      try {
        // 🔹 Message text decryption
        if (msg.message && msg.message_iv && msg.message_authTag) {
          const decMessage = decrypt(
            msg.message,
            msg.message_iv,
            msg.message_authTag
          );
          messageText = decMessage !== null ? decMessage : null;
        }
      } catch (e) {
        decryptionFailed = true;
        logger.warn('Message decryption failed', { messageId: msg._id, error: e.message });
      }
    
      try {
        // 🔹 Attachments (stored as encrypted JSON string)
        if (msg.attachments && msg.attachments_iv && msg.attachments_authTag) {
          const decAttachments = decrypt(
            msg.attachments,
            msg.attachments_iv,
            msg.attachments_authTag
          );
          if (decAttachments) {
            attachments = JSON.parse(decAttachments);
          }
        }
      } catch (e) {
        decryptionFailed = true;
        attachments = [];
        logger.warn('Attachments decryption/parsing failed', { messageId: msg._id, error: e.message });
      }
    
      return {
        id: msg._id,
        username,
        message: messageText,
        attachments,
        timestamp: msg.timestamp,
        createdBy: msg.createdBy || null,
        seenBy: msg.seenBy || [],
        decryptionFailed
      };
    });

    // Get online users (active in last 60 seconds)
    const oneMinuteAgo = new Date(Date.now() - 60000);
    const onlineUsersResult = await usersCollection
      .find({ 
        isOnline: true, 
        lastSeen: { $gte: oneMinuteAgo } 
      })
      .toArray();
    
    const onlineUsers = onlineUsersResult.map(u => u.username);

    // Count total for client pagination
    const totalMessages = await messagesCollection.countDocuments();

    logger.info('Messages retrieved', { 
      returned: decryptedMessages.length, 
      total: totalMessages, 
      onlineUsers: onlineUsers.length,
      user: req.user.username 
    });

    res.json({ 
      total: totalMessages, 
      skip, 
      limit, 
      messages: decryptedMessages,
      onlineUsers 
    });
  } catch (error) {
    logger.error('Error fetching messages', { error: error.message, stack: error.stack });
    res.status(500).json({ error: 'Failed to fetch messages' });
  }
});

// Post a new message
router.post('/messages', authenticateToken, async (req, res) => {
  const { username, message, attachments } = req.body;
  
  if (!username) {
    logger.warn('Message rejected - no username', { user: req.user.username });
    return res.status(400).json({ error: 'Username is required' });
  }
  
  if (!message && (!attachments || attachments.length === 0)) {
    logger.warn('Message rejected - no content', { username });
    return res.status(400).json({ error: 'Message or attachments are required' });
  }
  
  try {
    const encryptedUsername = encrypt(username);
    const encryptedMessage = message ? encrypt(message) : null;
    
    const iv = encryptedUsername.iv;
    const authTag = encryptedUsername.authTag;
    
    
    let encryptedAttachments = null;
    if (attachments && attachments.length > 0) {
      const attachmentsString = JSON.stringify(attachments);
      encryptedAttachments = encrypt(attachmentsString);
    }
    
    const messageDoc = {
      username: encryptedUsername.encrypted,
      username_iv: encryptedUsername.iv,
      username_authTag: encryptedUsername.authTag,
    
      message: encryptedMessage ? encryptedMessage.encrypted : null,
      message_iv: encryptedMessage ? encryptedMessage.iv : null,
      message_authTag: encryptedMessage ? encryptedMessage.authTag : null,
    
      attachments: encryptedAttachments ? encryptedAttachments.encrypted : null,
      attachments_iv: encryptedAttachments ? encryptedAttachments.iv : null,
      attachments_authTag: encryptedAttachments ? encryptedAttachments.authTag : null,
    
      timestamp: new Date(),
      createdBy: req.user.username
    };
    
    
    const result = await messagesCollection.insertOne(messageDoc);
    
    logger.success('Message saved to MongoDB', { 
      id: result.insertedId, 
      username,
      hasAttachments: attachments && attachments.length > 0,
      user: req.user.username
    });
    
    res.status(201).json({
      id: result.insertedId,
      message: 'Message saved successfully'
    });
  } catch (error) {
    logger.error('Error processing message', { 
      error: error.message, 
      stack: error.stack 
    });
    res.status(500).json({ error: 'Failed to process message' });
  }
});

// Delete specific message
router.delete('/messages/:id', authenticateToken, async (req, res) => {
  const { id } = req.params;
  
  try {
    const { ObjectId } = require('mongodb');
    const result = await messagesCollection.deleteOne({ _id: new ObjectId(id) });
    
    if (result.deletedCount === 0) {
      logger.warn('Message not found for deletion', { id, user: req.user.username });
      return res.status(404).json({ error: 'Message not found' });
    }
    
    logger.info('Message deleted', { id, user: req.user.username });
    res.json({ message: 'Message deleted successfully' });
  } catch (error) {
    logger.error('Error deleting message', { error: error.message, id });
    res.status(500).json({ error: 'Failed to delete message' });
  }
});

// Delete all messages (admin only)
router.delete('/messages', async (req, res) => {
  const adminPassword = req.get('x-admin-password');
  
  if (adminPassword !== process.env.ADMIN_PASSWORD) {
    logger.warn('Unauthorized delete all attempt', { ip: req.ip });
    return res.status(401).json({ error: 'Unauthorized' });
  }
  
  try {
    const result = await messagesCollection.deleteMany({});
    
    logger.warn('All messages deleted', { count: result.deletedCount, ip: req.ip });
    res.json({ message: 'All messages deleted', count: result.deletedCount });
  } catch (error) {
    logger.error('Error deleting all messages', { error: error.message });
    res.status(500).json({ error: 'Failed to delete messages' });
  }
});

// Mark messages as seen
router.post('/messages/seen', authenticateToken, async (req, res) => {
  const { messageIds, seenBy } = req.body;

  if (!messageIds || !Array.isArray(messageIds) || !seenBy) {
    return res.status(400).json({ error: 'messageIds array and seenBy are required' });
  }

  try {
    const { ObjectId } = require('mongodb');
    
    // Update multiple messages
    const result = await messagesCollection.updateMany(
      { _id: { $in: messageIds.map(id => new ObjectId(id)) } },
      { 
        $addToSet: { seenBy: seenBy },
        $set: { lastSeenAt: new Date() }
      }
    );

    logger.info('Messages marked as seen', { 
      count: result.modifiedCount, 
      seenBy,
      user: req.user.username 
    });

    res.json({ 
      success: true, 
      modifiedCount: result.modifiedCount 
    });
  } catch (error) {
    logger.error('Error marking messages as seen', { 
      error: error.message 
    });
    res.status(500).json({ error: 'Failed to mark messages as seen' });
  }
});

// Update user online status
router.post('/users/online', authenticateToken, async (req, res) => {
  const { username, isOnline } = req.body;

  if (!username || typeof isOnline !== 'boolean') {
    return res.status(400).json({ error: 'username and isOnline (boolean) are required' });
  }

  try {
    const result = await usersCollection.updateOne(
      { username },
      { 
        $set: { 
          isOnline,
          lastSeen: new Date()
        }
      },
      { upsert: true }
    );

    logger.info('User online status updated', { 
      username, 
      isOnline,
      user: req.user.username 
    });

    res.json({ 
      success: true, 
      username, 
      isOnline 
    });
  } catch (error) {
    logger.error('Error updating online status', { 
      error: error.message,
      username 
    });
    res.status(500).json({ error: 'Failed to update online status' });
  }
});

// Get database stats
router.get('/stats', authenticateToken, async (req, res) => {
  try {
    const count = await messagesCollection.countDocuments();
    
    res.json({ 
      totalMessages: count,
      encryption: 'AES-256-GCM',
      database: 'MongoDB'
    });
  } catch (error) {
    logger.error('Error getting stats', { error: error.message });
    res.status(500).json({ error: 'Failed to get stats' });
  }
});

// Get logs endpoint (admin only)
router.get('/logs', async (req, res) => {
  const adminPassword = req.get('x-admin-password');
  
  if (adminPassword !== process.env.ADMIN_PASSWORD) {
    logger.warn('Unauthorized logs access attempt', { ip: req.ip });
    return res.status(401).json({ error: 'Unauthorized' });
  }
  
  try {
    const logFiles = fs.readdirSync(logsDir)
      .filter(file => file.endsWith('.json'))
      .sort()
      .reverse();
    
    const latestLogFile = logFiles[0];
    if (!latestLogFile) {
      return res.json({ logs: [] });
    }
    
    const logContent = fs.readFileSync(
      path.join(logsDir, latestLogFile), 
      'utf8'
    );
    
    const logs = logContent
      .trim()
      .split('\n')
      .map(line => JSON.parse(line));
    
    res.json({ 
      logs,
      logFile: latestLogFile,
      totalLogs: logs.length
    });
  } catch (error) {
    logger.error('Error reading logs', { error: error.message });
    res.status(500).json({ error: 'Failed to read logs' });
  }
});

// Health check
router.get('/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    timestamp: new Date().toISOString(),
    encryption: 'AES-256-GCM',
    database: 'MongoDB',
    environment: process.env.NODE_ENV || 'development',
    basePath: '/backend2/api'
  });
});

// Mount router
app.use('/backend2/api', router);

// Root endpoint
app.get('/backend2', (req, res) => {
  res.json({
    message: 'Encrypted Chat API with MongoDB',
    version: '2.0.0',
    basePath: '/backend2/api',
    endpoints: {
      login: '/backend2/api/login',
      register: '/backend2/api/register',
      messages: '/backend2/api/messages',
      stats: '/backend2/api/stats',
      logs: '/backend2/api/logs',
      health: '/backend2/api/health'
    }
  });
});

// Error handling middleware
app.use((err, req, res, next) => {
  logger.error('Unhandled error', { 
    error: err.message, 
    stack: err.stack,
    path: req.path,
    method: req.method
  });
  
  res.status(500).json({ 
    error: 'Internal server error',
    message: process.env.NODE_ENV === 'development' ? err.message : undefined
  });
});

// Start server
async function startServer() {
  await connectToMongoDB();
  
  app.listen(PORT, () => {
    const startupInfo = {
      port: PORT,
      environment: process.env.NODE_ENV || 'development',
      encryption: 'AES-256-GCM',
      database: 'MongoDB',
      logsDirectory: logsDir,
      basePath: '/backend2/api',
      timestamp: new Date().toISOString()
    };
    
    logger.success('Server started successfully', startupInfo);
    
    console.log(`
╔═══════════════════════════════════════════════════════╗
║     Encrypted Chat Server with MongoDB Running       ║
╚═══════════════════════════════════════════════════════╝

🚀 Server URL: http://localhost:${PORT}
🌐 Production: https://latestnews24x7.com/backend2/api
🔐 Encryption: AES-256-GCM
📊 Database: MongoDB Atlas
📝 Logs Directory: ${logsDir}
🔑 Encryption Key: ${ENCRYPTION_KEY.substring(0, 16)}...

⚠️  IMPORTANT: Save your encryption key and JWT secret!

📡 API Endpoints:
   POST   /backend2/api/login             - User login
   POST   /backend2/api/register          - User registration
   GET    /backend2/api/messages          - Get messages (auth)
   POST   /backend2/api/messages          - Send message (auth)
   DELETE /backend2/api/messages/:id      - Delete message (auth)
   DELETE /backend2/api/messages          - Delete all (admin)
   GET    /backend2/api/stats             - Get stats (auth)
   GET    /backend2/api/logs              - Get logs (admin)
   GET    /backend2/api/health            - Health check

✅ Server is ready to accept connections!
    `);
  });
}

// Graceful shutdown
process.on('SIGINT', () => {
  logger.warn('Server shutdown initiated');
  console.log('\n\n🛑 Shutting down server...');
  process.exit(0);
});

// Handle uncaught exceptions
process.on('uncaughtException', (err) => {
  logger.error('Uncaught exception', { 
    error: err.message, 
    stack: err.stack 
  });
  process.exit(1);
});

// Handle unhandled promise rejections
process.on('unhandledRejection', (reason, promise) => {
  logger.error('Unhandled promise rejection', { 
    reason: reason?.toString(),
    promise: promise?.toString()
  });
});

startServer();