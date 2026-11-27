import { AlertCircle, Download, FileArchive, Play, ShieldCheck, Upload, X } from 'lucide-react';
import { useRef, useState } from 'react';
import type { ApkAnalysisReport } from '../types/analysis.ts';
import { formatBytes } from '../utils/format.ts';

interface ApkUploaderProps {
  fileInputRef: React.RefObject<HTMLInputElement | null>;
  onAnalysisComplete: (report: ApkAnalysisReport) => void;
}

const MAX_BYTES = 150 * 1024 * 1024;

export function ApkUploader({ fileInputRef, onAnalysisComplete }: ApkUploaderProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isLoadingSample, setIsLoadingSample] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [stageLabel, setStageLabel] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const activeXhrRef = useRef<XMLHttpRequest | null>(null);

  const validateAndSelectFile = (file: File | null) => {
    setErrorMessage(null);
    if (!file) {
      setSelectedFile(null);
      return;
    }

    const lowerName = file.name.toLowerCase();
    if (!lowerName.endsWith('.apk') && !lowerName.endsWith('.xapk')) {
      setSelectedFile(null);
      setErrorMessage(
        `Invalid file "${file.name}". Please select a valid Android package with a .apk or .xapk extension.`,
      );
      return;
    }

    if (file.size === 0) {
      setSelectedFile(null);
      setErrorMessage('The selected package file is empty (0 bytes).');
      return;
    }

    if (file.size > MAX_BYTES) {
      setSelectedFile(null);
      setErrorMessage(
        `File size (${formatBytes(file.size)}) exceeds the 150 MB maximum upload limit.`,
      );
      return;
    }

    setSelectedFile(file);
  };

  const handleFileInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0] ?? null;
    validateAndSelectFile(file);
    e.target.value = '';
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    if (isAnalyzing) return;
    const file = e.dataTransfer.files?.[0] ?? null;
    validateAndSelectFile(file);
  };

  const uploadAndAnalyze = (fileToSend: File) => {
    setErrorMessage(null);
    setIsAnalyzing(true);
    setUploadProgress(0);
    setStageLabel('Uploading APK to static analyzer...');

    const formData = new FormData();
    formData.append('apk', fileToSend);

    const xhr = new XMLHttpRequest();
    activeXhrRef.current = xhr;

    xhr.upload.addEventListener('progress', (event) => {
      if (event.lengthComputable) {
        const pct = Math.round((event.loaded / event.total) * 100);
        setUploadProgress(pct);
        if (pct >= 100) {
          setStageLabel('Parsing AndroidManifest.xml, permissions, and computing SHA-256...');
        }
      }
    });

    xhr.addEventListener('load', () => {
      activeXhrRef.current = null;
      setIsAnalyzing(false);
      setIsLoadingSample(false);
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const report = JSON.parse(xhr.responseText) as ApkAnalysisReport;
          setSelectedFile(null);
          setUploadProgress(0);
          setStageLabel('');
          onAnalysisComplete(report);
        } catch {
          setErrorMessage('Received an invalid response from the analysis server.');
        }
      } else {
        try {
          const errBody = JSON.parse(xhr.responseText) as { error?: string };
          setErrorMessage(errBody.error || `Analysis failed with status ${xhr.status}.`);
        } catch {
          setErrorMessage(`Analysis failed with status ${xhr.status}.`);
        }
      }
    });

    xhr.addEventListener('error', () => {
      activeXhrRef.current = null;
      setIsAnalyzing(false);
      setIsLoadingSample(false);
      setErrorMessage('Network error while uploading APK. Please check your connection and retry.');
    });

    xhr.open('POST', '/api/analyze');
    xhr.send(formData);
  };

  const handleAnalyzeSample = async () => {
    if (isAnalyzing || isLoadingSample) return;
    setErrorMessage(null);
    setIsLoadingSample(true);
    try {
      const res = await fetch('/api/sample-apk');
      if (!res.ok) {
        throw new Error('Could not retrieve sample APK.');
      }
      const blob = await res.blob();
      const sampleFile = new File([blob], 'campus-notes-demo.apk', {
        type: 'application/vnd.android.package-archive',
      });
      setSelectedFile(sampleFile);
      uploadAndAnalyze(sampleFile);
    } catch {
      setIsLoadingSample(false);
      setErrorMessage('Unable to load the sample APK fixture.');
    }
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          if (!isAnalyzing) setIsDragging(true);
        }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
        className={`rounded-lg border border-dashed p-6 sm:p-8 text-center transition-colors ${
          isDragging
            ? 'border-emerald-400 bg-emerald-500/5'
            : 'border-slate-700/80 bg-[#0B101B]'
        }`}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept=".apk,.xapk"
          onChange={handleFileInputChange}
          className="sr-only"
          aria-label="Select APK or XAPK file"
        />

        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-lg border border-slate-700 bg-[#141D2F] text-emerald-400">
          <Upload className="h-6 w-6" aria-hidden="true" />
        </div>

        <h2 className="mt-4 text-lg font-semibold text-slate-100 sm:text-xl">
          Static APK &amp; XAPK Security Inspection
        </h2>
        <p className="mx-auto mt-1.5 max-w-xl text-sm text-slate-400">
          Choose an Android <code className="text-slate-200">.apk</code> or split-bundle{' '}
          <code className="text-slate-200">.xapk</code> package from your phone or computer to
          inspect its manifest flags, requested permissions, exported components, and signing
          integrity.
        </p>

        <div className="mt-6 flex flex-col items-center justify-center gap-3 sm:flex-row">
          <button
            type="button"
            disabled={isAnalyzing}
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-emerald-400 disabled:cursor-not-allowed disabled:opacity-60 sm:w-auto whitespace-nowrap shrink-0"
          >
            <FileArchive className="h-4 w-4" aria-hidden="true" />
            <span>Select APK to Analyze</span>
          </button>

          {selectedFile && !isAnalyzing && (
            <button
              type="button"
              onClick={() => uploadAndAnalyze(selectedFile)}
              className="inline-flex min-h-[48px] w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-6 py-3 text-sm font-semibold text-slate-950 transition-colors hover:bg-cyan-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-400 sm:w-auto whitespace-nowrap shrink-0"
            >
              <Play className="h-4 w-4" aria-hidden="true" />
              <span>Analyze APK</span>
            </button>
          )}
        </div>

        {selectedFile && (
          <div className="mx-auto mt-5 flex max-w-lg items-center justify-between gap-3 rounded-lg border border-slate-700/80 bg-[#101725] px-4 py-3 text-left">
            <div className="min-w-0">
              <p className="truncate font-mono text-sm font-medium text-slate-100">
                {selectedFile.name}
              </p>
              <p className="mt-0.5 text-xs text-slate-400 tabular-nums">
                {formatBytes(selectedFile.size)} · Ready for static scan
              </p>
            </div>
            {!isAnalyzing && (
              <button
                type="button"
                onClick={() => {
                  setSelectedFile(null);
                  setErrorMessage(null);
                }}
                aria-label="Clear selected file"
                className="flex min-h-[44px] min-w-[44px] shrink-0 items-center justify-center rounded-md text-slate-400 transition-colors hover:bg-slate-800 hover:text-slate-200"
              >
                <X className="h-4 w-4" />
              </button>
            )}
          </div>
        )}

        {isAnalyzing && (
          <div className="mx-auto mt-5 max-w-lg text-left">
            <div className="flex items-center justify-between text-xs text-slate-300">
              <span>{stageLabel}</span>
              <span className="font-mono tabular-nums">{uploadProgress}%</span>
            </div>
            <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full bg-emerald-400 transition-all duration-150"
                style={{ width: `${Math.max(6, uploadProgress)}%` }}
              />
            </div>
          </div>
        )}

        {errorMessage && (
          <div
            role="alert"
            className="mx-auto mt-5 flex max-w-lg items-start gap-2.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-left text-sm text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        <div className="mt-6 flex flex-wrap items-center justify-center gap-x-4 gap-y-2 text-xs text-slate-400">
          <button
            type="button"
            disabled={isAnalyzing || isLoadingSample}
            onClick={handleAnalyzeSample}
            className="inline-flex min-h-[40px] items-center gap-1.5 font-medium text-cyan-400 underline-offset-4 hover:text-cyan-300 hover:underline disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{isLoadingSample ? 'Loading sample APK...' : 'Analyze Sample Demo APK'}</span>
          </button>
          <span aria-hidden="true" className="text-slate-600">
            ·
          </span>
          <a
            href="/api/sample-apk"
            download="campus-notes-demo.apk"
            className="inline-flex min-h-[40px] items-center gap-1.5 font-medium text-slate-300 underline-offset-4 hover:text-white hover:underline"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Download sample .apk</span>
          </a>
        </div>
      </div>

      <div className="mt-4 flex items-start gap-2.5 text-xs leading-relaxed text-slate-400">
        <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
        <p>
          Selected APK and XAPK files are uploaded to the analysis server (max 150 MB) strictly for
          static binary manifest and archive inspection. Files are never installed or executed, and
          temporary uploads are deleted immediately after analysis completes.
        </p>
      </div>
    </section>
  );
}
