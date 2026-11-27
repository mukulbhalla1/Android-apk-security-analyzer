import crypto from 'crypto';
import express from 'express';
import fs from 'fs';
import multer from 'multer';
import os from 'os';
import path from 'path';
import { ApkValidationError, analyzePackageFile } from './server/apkAnalyzer.ts';
import {
  deleteAnalysisById,
  getAnalysisById,
  getDashboardStats,
  listAnalyses,
  saveAnalysisReport,
} from './server/database.ts';
import { generateHtmlReport, generateTextReport } from './server/reportGenerator.ts';
import { getSampleDemoApkBuffer } from './server/sampleApkBuilder.ts';

const PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD_BYTES = 150 * 1024 * 1024; // 150 MB
const UPLOAD_TMP_DIR = path.join(os.tmpdir(), 'apk-analyzer-uploads');

if (!fs.existsSync(UPLOAD_TMP_DIR)) {
  fs.mkdirSync(UPLOAD_TMP_DIR, { recursive: true });
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => {
    cb(null, UPLOAD_TMP_DIR);
  },
  filename: (_req, _file, cb) => {
    cb(null, `${crypto.randomUUID()}.apk.tmp`);
  },
});

const upload = multer({
  storage,
  limits: {
    fileSize: MAX_UPLOAD_BYTES,
    files: 1,
  },
  fileFilter: (_req, file, cb) => {
    const baseName = path.basename(file.originalname || '').toLowerCase();
    if (!baseName.endsWith('.apk') && !baseName.endsWith('.xapk')) {
      cb(new ApkValidationError('Only .apk and .xapk files are accepted for analysis.'));
      return;
    }
    cb(null, true);
  },
});

function sanitizeDownloadBaseName(rawName: string): string {
  const cleaned = rawName.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/\.+/g, '.');
  return cleaned.slice(0, 64) || 'apk_security_report';
}

async function cleanupTempFile(filePath: string | undefined): Promise<void> {
  if (!filePath) return;
  const resolved = path.resolve(filePath);
  if (!resolved.startsWith(path.resolve(UPLOAD_TMP_DIR) + path.sep)) {
    return;
  }
  try {
    await fs.promises.unlink(resolved);
  } catch {
    // Temp file already removed or inaccessible
  }
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok' });
  });

  app.get('/api/stats', (_req, res) => {
    try {
      res.json(getDashboardStats());
    } catch {
      res.status(500).json({ error: 'Failed to retrieve analysis statistics.' });
    }
  });

  app.get('/api/analyses', (req, res) => {
    try {
      const search = typeof req.query.search === 'string' ? req.query.search : undefined;
      const risk = typeof req.query.risk === 'string' ? req.query.risk : undefined;
      res.json(listAnalyses(search, risk));
    } catch {
      res.status(500).json({ error: 'Failed to load analysis history.' });
    }
  });

  app.get('/api/analyses/:id', (req, res) => {
    const id = req.params.id;
    if (!/^[a-zA-Z0-9-]+$/.test(id)) {
      res.status(400).json({ error: 'Invalid report identifier.' });
      return;
    }
    try {
      const report = getAnalysisById(id);
      if (!report) {
        res.status(404).json({ error: 'Analysis report not found.' });
        return;
      }
      res.json(report);
    } catch {
      res.status(500).json({ error: 'Failed to load analysis report.' });
    }
  });

  app.delete('/api/analyses/:id', (req, res) => {
    const id = req.params.id;
    if (!/^[a-zA-Z0-9-]+$/.test(id)) {
      res.status(400).json({ error: 'Invalid report identifier.' });
      return;
    }
    try {
      const deleted = deleteAnalysisById(id);
      if (!deleted) {
        res.status(404).json({ error: 'Analysis report not found.' });
        return;
      }
      res.json({ deleted: true });
    } catch {
      res.status(500).json({ error: 'Failed to delete analysis record.' });
    }
  });

  app.get('/api/analyses/:id/report', (req, res) => {
    const id = req.params.id;
    const format = req.query.format === 'txt' ? 'txt' : 'html';
    if (!/^[a-zA-Z0-9-]+$/.test(id)) {
      res.status(400).json({ error: 'Invalid report identifier.' });
      return;
    }
    try {
      const report = getAnalysisById(id);
      if (!report) {
        res.status(404).json({ error: 'Analysis report not found.' });
        return;
      }
      const safeName = sanitizeDownloadBaseName(report.metadata.packageName || 'apk_report');
      if (format === 'txt') {
        const text = generateTextReport(report);
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="${safeName}-security-report.txt"`,
        );
        res.send(text);
      } else {
        const html = generateHtmlReport(report);
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `attachment; filename="${safeName}-security-report.html"`,
        );
        res.send(html);
      }
    } catch {
      res.status(500).json({ error: 'Failed to generate downloadable report.' });
    }
  });

  app.get('/api/sample-apk', (_req, res) => {
    const apkBuffer = getSampleDemoApkBuffer();
    res.setHeader('Content-Type', 'application/vnd.android.package-archive');
    res.setHeader('Content-Disposition', 'attachment; filename="campus-notes-demo.apk"');
    res.send(apkBuffer);
  });

  app.post('/api/analyze', (req, res) => {
    upload.single('apk')(req, res, async (uploadErr) => {
      if (uploadErr) {
        if (uploadErr instanceof multer.MulterError) {
          if (uploadErr.code === 'LIMIT_FILE_SIZE') {
            res.status(413).json({
              error: 'Package file exceeds the 150 MB maximum upload limit.',
            });
            return;
          }
          res.status(400).json({ error: `Upload error: ${uploadErr.message}` });
          return;
        }
        if (uploadErr instanceof ApkValidationError) {
          res.status(400).json({ error: uploadErr.message });
          return;
        }
        res.status(400).json({ error: 'Failed to process file upload.' });
        return;
      }

      const uploadedFile = req.file;
      if (!uploadedFile) {
        res.status(400).json({ error: 'No APK file was provided.' });
        return;
      }

      try {
        const safeOriginalName = path.basename(uploadedFile.originalname || 'uploaded.apk');
        const report = await analyzePackageFile(
          uploadedFile.path,
          safeOriginalName,
          uploadedFile.size,
          UPLOAD_TMP_DIR,
        );
        saveAnalysisReport(report);
        res.status(201).json(report);
      } catch (err) {
        if (err instanceof ApkValidationError) {
          res.status(422).json({ error: err.message });
          return;
        }
        res.status(500).json({
          error: 'Static analysis failed while inspecting the uploaded APK.',
        });
      } finally {
        await cleanupTempFile(uploadedFile.path);
      }
    });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Android APK Security Analyzer listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
