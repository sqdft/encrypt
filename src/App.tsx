/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState, useEffect } from 'react';
import CryptoJS from 'crypto-js';
import forge from 'node-forge';
import { Lock, Unlock, Copy, Shield, KeyRound, ArrowRightLeft, Check, AlertCircle, Key, RefreshCw, Send, Hash } from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';

const extractBase64Key = (pem: string) => {
  return pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
};

const formatAsPem = (base64Key: string, type: 'PUBLIC KEY' | 'RSA PRIVATE KEY') => {
  if (base64Key.includes('-----BEGIN')) return base64Key;
  const cleanKey = base64Key.replace(/\s+/g, '');
  const chunks = cleanKey.match(/.{1,64}/g) || [];
  return `-----BEGIN ${type}-----\n${chunks.join('\n')}\n-----END ${type}-----`;
};

export default function App() {
  const [cryptoType, setCryptoType] = useState<'symmetric' | 'asymmetric'>('symmetric');
  
  // Symmetric State
  const [mode, setMode] = useState<'encrypt' | 'decrypt'>('encrypt');
  const [algorithm, setAlgorithm] = useState('AES');
  const [secretKey, setSecretKey] = useState('');
  const [inputText, setInputText] = useState('');
  const [outputText, setOutputText] = useState('');
  
  // Asymmetric State
  const [rsaMode, setRsaMode] = useState<'generate' | 'encrypt' | 'decrypt'>('generate');
  const [myPublicKey, setMyPublicKey] = useState('');
  const [myPrivateKey, setMyPrivateKey] = useState('');
  const [isGenerating, setIsGenerating] = useState(false);
  
  const [rsaInputText, setRsaInputText] = useState('');
  const [rsaTargetKey, setRsaTargetKey] = useState(''); // Used for either recipient's public key or my private key
  const [rsaOutputText, setRsaOutputText] = useState('');

  const [teamCode, setTeamCode] = useState('');
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');

  // Symmetric Effect
  useEffect(() => {
    if (cryptoType === 'symmetric') {
      processSymmetric();
    }
  }, [inputText, secretKey, mode, algorithm, cryptoType, teamCode]);

  // Asymmetric Effect
  useEffect(() => {
    if (cryptoType === 'asymmetric' && rsaMode !== 'generate') {
      processAsymmetric();
    }
  }, [rsaInputText, rsaTargetKey, rsaMode, cryptoType, teamCode]);

  const processSymmetric = () => {
    setError('');
    if (!inputText) {
      setOutputText('');
      return;
    }
    if (!secretKey) {
      setOutputText('');
      setError('请输入团队密钥 (Secret Key)');
      return;
    }

    const cleanInput = inputText.replace(/^\s*\[Team-[A-Z0-9]{6}\]\s*/i, '').trim();
    const prefix = teamCode ? `[Team-${CryptoJS.SHA256(teamCode).toString().substring(0, 6).toUpperCase()}]\n` : '';

    try {
      if (mode === 'encrypt') {
        let encrypted = '';
        switch (algorithm) {
          case 'AES': encrypted = CryptoJS.AES.encrypt(cleanInput, secretKey).toString(); break;
          case 'TripleDES': encrypted = CryptoJS.TripleDES.encrypt(cleanInput, secretKey).toString(); break;
          case 'Rabbit': encrypted = CryptoJS.Rabbit.encrypt(cleanInput, secretKey).toString(); break;
          case 'RC4': encrypted = CryptoJS.RC4.encrypt(cleanInput, secretKey).toString(); break;
        }
        setOutputText(prefix + encrypted);
      } else {
        let decrypted = '';
        let bytes;
        switch (algorithm) {
          case 'AES': bytes = CryptoJS.AES.decrypt(cleanInput, secretKey); break;
          case 'TripleDES': bytes = CryptoJS.TripleDES.decrypt(cleanInput, secretKey); break;
          case 'Rabbit': bytes = CryptoJS.Rabbit.decrypt(cleanInput, secretKey); break;
          case 'RC4': bytes = CryptoJS.RC4.decrypt(cleanInput, secretKey); break;
        }
        
        if (bytes) {
          decrypted = bytes.toString(CryptoJS.enc.Utf8);
          if (!decrypted) throw new Error('Decryption failed');
          setOutputText(decrypted);
        } else {
          throw new Error('Decryption failed');
        }
      }
    } catch (err) {
      setOutputText('');
      setError('解密失败：密钥错误、算法不匹配或密文损坏。');
    }
  };

  const generateRSAKeys = () => {
    setIsGenerating(true);
    setError('');
    
    // Use setTimeout to allow UI to render the loading state
    setTimeout(() => {
      try {
        // Generate a 1024-bit key pair (fast enough for browser demo, 2048 is more secure but slower)
        const keypair = forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });
        const pubPem = forge.pki.publicKeyToPem(keypair.publicKey);
        const privPem = forge.pki.privateKeyToPem(keypair.privateKey);
        
        setMyPublicKey(extractBase64Key(pubPem));
        setMyPrivateKey(extractBase64Key(privPem));
      } catch (err) {
        setError('密钥生成失败');
      } finally {
        setIsGenerating(false);
      }
    }, 50);
  };

  const processAsymmetric = () => {
    setError('');
    if (!rsaInputText) {
      setRsaOutputText('');
      return;
    }
    if (!rsaTargetKey) {
      setRsaOutputText('');
      setError(rsaMode === 'encrypt' ? '请输入接收方的公钥 (Public Key)' : '请输入你的私钥 (Private Key)');
      return;
    }

    const cleanInput = rsaInputText.replace(/^\s*\[Team-[A-Z0-9]{6}\]\s*/i, '').trim();
    const prefix = teamCode ? `[Team-${CryptoJS.SHA256(teamCode).toString().substring(0, 6).toUpperCase()}]\n` : '';

    try {
      if (rsaMode === 'encrypt') {
        // Encrypt with Public Key
        const pemKey = formatAsPem(rsaTargetKey, 'PUBLIC KEY');
        const publicKey = forge.pki.publicKeyFromPem(pemKey);
        const encrypted = publicKey.encrypt(forge.util.encodeUtf8(cleanInput), 'RSA-OAEP');
        setRsaOutputText(prefix + forge.util.encode64(encrypted));
      } else if (rsaMode === 'decrypt') {
        // Decrypt with Private Key
        const pemKey = formatAsPem(rsaTargetKey, 'RSA PRIVATE KEY');
        const privateKey = forge.pki.privateKeyFromPem(pemKey);
        const decrypted = privateKey.decrypt(forge.util.decode64(cleanInput), 'RSA-OAEP');
        setRsaOutputText(forge.util.decodeUtf8(decrypted));
      }
    } catch (err) {
      setRsaOutputText('');
      setError(rsaMode === 'encrypt' ? '加密失败：公钥格式错误。' : '解密失败：私钥错误或密文损坏。');
    }
  };

  const handleCopy = (text: string) => {
    if (!text) return;
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const toggleSymmetricMode = () => {
    setMode(mode === 'encrypt' ? 'decrypt' : 'encrypt');
    setInputText(outputText);
  };

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 font-sans p-4 md:p-8 flex flex-col items-center">
      <div className="w-full max-w-5xl">
        
        {/* Header */}
        <header className="flex flex-col md:flex-row md:items-center justify-between gap-6 mb-8 border-b border-zinc-800 pb-6">
          <div className="flex items-center gap-3">
            <div className="p-3 bg-emerald-500/10 rounded-xl border border-emerald-500/20">
              <Shield className="w-8 h-8 text-emerald-400" />
            </div>
            <div>
              <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-white">
                CryptoVault <span className="text-zinc-500 font-normal text-lg ml-2">团队加密系统</span>
              </h1>
              <p className="text-zinc-400 text-sm mt-1">
                端到端文本加密工具，确保您的团队信息安全。
              </p>
            </div>
          </div>

          {/* Crypto Type Selector */}
          <div className="flex bg-zinc-900 rounded-lg p-1 border border-zinc-800 self-start md:self-auto">
            <button
              onClick={() => setCryptoType('symmetric')}
              className={`px-4 py-2 text-sm font-medium rounded-md transition-all ${
                cryptoType === 'symmetric' 
                  ? 'bg-zinc-800 text-white shadow-sm border border-zinc-700' 
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              对称加密 (AES)
            </button>
            <button
              onClick={() => setCryptoType('asymmetric')}
              className={`px-4 py-2 text-sm font-medium rounded-md transition-all ${
                cryptoType === 'asymmetric' 
                  ? 'bg-zinc-800 text-white shadow-sm border border-zinc-700' 
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              非对称加密 (RSA)
            </button>
          </div>
        </header>

        {/* Main Content */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          
          {/* Left Column: Config & Input */}
          <div className="lg:col-span-5 space-y-6">
            
            {/* Team Tag Card */}
            <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-5 shadow-lg">
              <h2 className="text-sm font-semibold text-zinc-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                <Hash className="w-4 h-4" />
                匿名防伪标识 (Team Tag)
              </h2>
              <div>
                <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                  团队暗号 (输入任意词，将生成不可逆的 Hash 作为公开标识)
                </label>
                <input
                  type="text"
                  value={teamCode}
                  onChange={(e) => setTeamCode(e.target.value)}
                  placeholder="例如：CryptoRangers2024"
                  className="w-full bg-zinc-950 border border-zinc-800 text-zinc-200 rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/50 focus:border-emerald-500 transition-colors font-mono"
                />
                {teamCode && (
                  <p className="mt-3 text-xs text-emerald-400/80 flex items-center gap-1.5 bg-emerald-500/10 p-2 rounded-md border border-emerald-500/20">
                    <Check className="w-3.5 h-3.5 shrink-0" />
                    <span>发出的密文将带有前缀: <strong className="text-emerald-400 font-mono">[Team-{CryptoJS.SHA256(teamCode).toString().substring(0, 6).toUpperCase()}]</strong></span>
                  </p>
                )}
              </div>
            </div>

            {cryptoType === 'symmetric' ? (
              /* SYMMETRIC CONFIG */
              <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-5 shadow-lg">
                <h2 className="text-sm font-semibold text-zinc-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                  <KeyRound className="w-4 h-4" />
                  对称加密配置 (共享密钥)
                </h2>
                
                <div className="space-y-4">
                  {/* Mode Toggle */}
                  <div className="flex bg-zinc-950 rounded-lg p-1 border border-zinc-800">
                    <button
                      onClick={() => setMode('encrypt')}
                      className={`flex-1 flex items-center justify-center gap-2 py-2 text-sm font-medium rounded-md transition-all ${
                        mode === 'encrypt' 
                          ? 'bg-emerald-600 text-white shadow-sm' 
                          : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/50'
                      }`}
                    >
                      <Lock className="w-4 h-4" />
                      加密 (Encrypt)
                    </button>
                    <button
                      onClick={() => setMode('decrypt')}
                      className={`flex-1 flex items-center justify-center gap-2 py-2 text-sm font-medium rounded-md transition-all ${
                        mode === 'decrypt' 
                          ? 'bg-indigo-600 text-white shadow-sm' 
                          : 'text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800/50'
                      }`}
                    >
                      <Unlock className="w-4 h-4" />
                      解密 (Decrypt)
                    </button>
                  </div>

                  {/* Algorithm Select */}
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                      加密算法 (Algorithm)
                    </label>
                    <select
                      value={algorithm}
                      onChange={(e) => setAlgorithm(e.target.value)}
                      className="w-full bg-zinc-950 border border-zinc-800 text-zinc-200 rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/50 focus:border-emerald-500 transition-colors appearance-none"
                    >
                      <option value="AES">AES (推荐，最安全)</option>
                      <option value="TripleDES">TripleDES</option>
                      <option value="Rabbit">Rabbit</option>
                      <option value="RC4">RC4</option>
                    </select>
                  </div>

                  {/* Secret Key */}
                  <div>
                    <label className="block text-xs font-medium text-zinc-400 mb-1.5">
                      团队密钥 (Secret Key) - 必须安全传输
                    </label>
                    <input
                      type="password"
                      value={secretKey}
                      onChange={(e) => setSecretKey(e.target.value)}
                      placeholder="输入你们约定的密码..."
                      className="w-full bg-zinc-950 border border-zinc-800 text-zinc-200 rounded-lg px-3 py-2.5 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/50 focus:border-emerald-500 transition-colors font-mono"
                    />
                  </div>
                </div>
              </div>
            ) : (
              /* ASYMMETRIC CONFIG */
              <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-5 shadow-lg">
                <h2 className="text-sm font-semibold text-zinc-300 uppercase tracking-wider mb-4 flex items-center gap-2">
                  <Key className="w-4 h-4" />
                  非对称加密 (RSA)
                </h2>
                
                <div className="space-y-4">
                  {/* RSA Mode Toggle */}
                  <div className="flex bg-zinc-950 rounded-lg p-1 border border-zinc-800">
                    <button
                      onClick={() => { setRsaMode('generate'); setError(''); }}
                      className={`flex-1 flex items-center justify-center gap-1.5 py-2 text-xs font-medium rounded-md transition-all ${
                        rsaMode === 'generate' ? 'bg-zinc-800 text-white shadow-sm' : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      <KeyRound className="w-3.5 h-3.5" />
                      生成密钥对
                    </button>
                    <button
                      onClick={() => { setRsaMode('encrypt'); setError(''); setRsaTargetKey(''); setRsaInputText(''); }}
                      className={`flex-1 flex items-center justify-center gap-1.5 py-2 text-xs font-medium rounded-md transition-all ${
                        rsaMode === 'encrypt' ? 'bg-emerald-600 text-white shadow-sm' : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      <Lock className="w-3.5 h-3.5" />
                      公钥加密
                    </button>
                    <button
                      onClick={() => { setRsaMode('decrypt'); setError(''); setRsaTargetKey(myPrivateKey); setRsaInputText(''); }}
                      className={`flex-1 flex items-center justify-center gap-1.5 py-2 text-xs font-medium rounded-md transition-all ${
                        rsaMode === 'decrypt' ? 'bg-indigo-600 text-white shadow-sm' : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      <Unlock className="w-3.5 h-3.5" />
                      私钥解密
                    </button>
                  </div>

                  {rsaMode === 'generate' && (
                    <div className="pt-2">
                      <p className="text-xs text-zinc-400 mb-4 leading-relaxed">
                        非对称加密需要一对密钥。你可以把<strong className="text-emerald-400">公钥</strong>发给任何人，但必须把<strong className="text-indigo-400">私钥</strong>死死藏在自己电脑里。
                      </p>
                      <button
                        onClick={generateRSAKeys}
                        disabled={isGenerating}
                        className="w-full flex items-center justify-center gap-2 bg-zinc-100 hover:bg-white text-zinc-900 py-2.5 rounded-lg text-sm font-semibold transition-colors disabled:opacity-50"
                      >
                        {isGenerating ? <RefreshCw className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                        {isGenerating ? '正在生成 1024-bit 密钥对...' : '生成我的 RSA 密钥对'}
                      </button>
                    </div>
                  )}

                  {rsaMode === 'encrypt' && (
                    <div className="pt-2">
                      <label className="block text-xs font-medium text-zinc-400 mb-1.5 flex justify-between">
                        <span>接收方的公钥 (Public Key)</span>
                        <span className="text-emerald-500/70">用来锁门</span>
                      </label>
                      <textarea
                        value={rsaTargetKey}
                        onChange={(e) => setRsaTargetKey(e.target.value)}
                        placeholder="粘贴你要发送给的人的公钥 (纯 Base64 字符串)..."
                        className="w-full h-24 bg-zinc-950 border border-zinc-800 text-emerald-400/80 rounded-lg p-3 text-xs focus:outline-none focus:ring-2 focus:ring-emerald-500/50 focus:border-emerald-500 transition-colors resize-none font-mono"
                      />
                    </div>
                  )}

                  {rsaMode === 'decrypt' && (
                    <div className="pt-2">
                      <label className="block text-xs font-medium text-zinc-400 mb-1.5 flex justify-between">
                        <span>你的私钥 (Private Key)</span>
                        <span className="text-indigo-500/70">用来开门 (绝不外传)</span>
                      </label>
                      <textarea
                        value={rsaTargetKey}
                        onChange={(e) => setRsaTargetKey(e.target.value)}
                        placeholder="粘贴你自己的私钥 (纯 Base64 字符串)..."
                        className="w-full h-24 bg-zinc-950 border border-zinc-800 text-indigo-400/80 rounded-lg p-3 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500/50 focus:border-indigo-500 transition-colors resize-none font-mono"
                      />
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* Input Card (Only show if not generating keys) */}
            {!(cryptoType === 'asymmetric' && rsaMode === 'generate') && (
              <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-5 shadow-lg flex flex-col h-64">
                <div className="flex items-center justify-between mb-3">
                  <h2 className="text-sm font-semibold text-zinc-300 uppercase tracking-wider">
                    {(cryptoType === 'symmetric' && mode === 'encrypt') || (cryptoType === 'asymmetric' && rsaMode === 'encrypt') 
                      ? '明文输入 (Plaintext)' 
                      : '密文输入 (Ciphertext)'}
                  </h2>
                </div>
                <textarea
                  value={cryptoType === 'symmetric' ? inputText : rsaInputText}
                  onChange={(e) => cryptoType === 'symmetric' ? setInputText(e.target.value) : setRsaInputText(e.target.value)}
                  placeholder={(cryptoType === 'symmetric' && mode === 'encrypt') || (cryptoType === 'asymmetric' && rsaMode === 'encrypt') 
                    ? "在此输入你要加密的秘密信息..." 
                    : "在此粘贴你要解密的密文..."}
                  className="flex-1 w-full bg-zinc-950 border border-zinc-800 text-zinc-200 rounded-lg p-3 text-sm focus:outline-none focus:ring-2 focus:ring-emerald-500/50 focus:border-emerald-500 transition-colors resize-none font-mono"
                />
              </div>
            )}
            
          </div>

          {/* Middle: Transfer Button (Desktop only, only for symmetric) */}
          <div className="hidden lg:flex col-span-1 items-center justify-center">
            {cryptoType === 'symmetric' && (
              <button 
                onClick={toggleSymmetricMode}
                className="p-3 bg-zinc-900 border border-zinc-800 rounded-full text-zinc-400 hover:text-white hover:bg-zinc-800 hover:border-zinc-700 transition-all shadow-lg group"
                title="切换模式并将结果作为输入"
              >
                <ArrowRightLeft className="w-5 h-5 group-hover:scale-110 transition-transform" />
              </button>
            )}
          </div>

          {/* Right Column: Output */}
          <div className="lg:col-span-6 flex flex-col h-full min-h-[400px]">
            <div className="bg-zinc-900 border border-zinc-800 rounded-2xl p-5 shadow-lg flex-1 flex flex-col relative overflow-hidden">
              
              {/* Background Decoration */}
              <div className="absolute top-0 right-0 -mt-16 -mr-16 w-64 h-64 bg-emerald-500/5 rounded-full blur-3xl pointer-events-none"></div>
              
              {cryptoType === 'asymmetric' && rsaMode === 'generate' ? (
                /* RSA KEY GENERATION OUTPUT */
                <div className="flex-1 relative z-10 flex flex-col h-full">
                  <h2 className="text-sm font-semibold text-zinc-300 uppercase tracking-wider mb-4">
                    你的密钥对 (Key Pair)
                  </h2>
                  
                  {myPublicKey ? (
                    <div className="flex-1 flex flex-col gap-4 overflow-y-auto pr-2 custom-scrollbar">
                      {/* Public Key */}
                      <div className="flex flex-col">
                        <div className="flex items-center justify-between mb-2">
                          <label className="text-xs font-medium text-emerald-400 flex items-center gap-1.5">
                            <Send className="w-3.5 h-3.5" />
                            公钥 (Public Key) - 发送给你的组员
                          </label>
                          <button onClick={() => handleCopy(myPublicKey)} className="text-xs text-zinc-400 hover:text-white flex items-center gap-1">
                            <Copy className="w-3 h-3" /> 复制
                          </button>
                        </div>
                        <textarea
                          readOnly
                          value={myPublicKey}
                          className="w-full h-32 bg-zinc-950/50 border border-emerald-500/20 text-emerald-400/70 rounded-lg p-3 text-[10px] focus:outline-none resize-none font-mono"
                        />
                      </div>
                      
                      {/* Private Key */}
                      <div className="flex flex-col">
                        <div className="flex items-center justify-between mb-2">
                          <label className="text-xs font-medium text-indigo-400 flex items-center gap-1.5">
                            <Shield className="w-3.5 h-3.5" />
                            私钥 (Private Key) - 绝对不要发送给任何人！
                          </label>
                          <button onClick={() => handleCopy(myPrivateKey)} className="text-xs text-zinc-400 hover:text-white flex items-center gap-1">
                            <Copy className="w-3 h-3" /> 复制
                          </button>
                        </div>
                        <textarea
                          readOnly
                          value={myPrivateKey}
                          className="w-full h-48 bg-zinc-950/50 border border-indigo-500/20 text-indigo-400/70 rounded-lg p-3 text-[10px] focus:outline-none resize-none font-mono"
                        />
                      </div>
                    </div>
                  ) : (
                    <div className="flex-1 flex flex-col items-center justify-center text-center p-6 border-2 border-dashed border-zinc-800 rounded-xl">
                      <Key className="w-12 h-12 text-zinc-800 mb-4" />
                      <p className="text-zinc-500 text-sm max-w-xs">
                        点击左侧按钮生成你的专属 RSA 密钥对。
                      </p>
                    </div>
                  )}
                </div>
              ) : (
                /* STANDARD TEXT OUTPUT */
                <>
                  <div className="flex items-center justify-between mb-4 relative z-10">
                    <h2 className="text-sm font-semibold text-zinc-300 uppercase tracking-wider flex items-center gap-2">
                      {(cryptoType === 'symmetric' && mode === 'encrypt') || (cryptoType === 'asymmetric' && rsaMode === 'encrypt') 
                        ? '加密结果 (Ciphertext)' 
                        : '解密结果 (Plaintext)'}
                    </h2>
                    <button
                      onClick={() => handleCopy(cryptoType === 'symmetric' ? outputText : rsaOutputText)}
                      disabled={cryptoType === 'symmetric' ? !outputText : !rsaOutputText}
                      className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-all ${
                        (cryptoType === 'symmetric' ? !outputText : !rsaOutputText)
                          ? 'bg-zinc-800/50 text-zinc-600 cursor-not-allowed' 
                          : copied 
                            ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' 
                            : 'bg-zinc-800 text-zinc-300 hover:bg-zinc-700 hover:text-white border border-zinc-700'
                      }`}
                    >
                      {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                      {copied ? '已复制' : '复制结果'}
                    </button>
                  </div>

                  <div className="flex-1 relative z-10 flex flex-col">
                    <AnimatePresence mode="wait">
                      {error ? (
                        <motion.div
                          key="error"
                          initial={{ opacity: 0, y: 5 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={{ opacity: 0, y: -5 }}
                          className="flex-1 flex flex-col items-center justify-center text-center p-6 border-2 border-dashed border-red-500/20 rounded-xl bg-red-500/5"
                        >
                          <AlertCircle className="w-10 h-10 text-red-400 mb-3" />
                          <p className="text-red-400 font-medium">{error}</p>
                        </motion.div>
                      ) : (cryptoType === 'symmetric' ? outputText : rsaOutputText) ? (
                        <motion.div
                          key="output"
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          className="flex-1"
                        >
                          <textarea
                            readOnly
                            value={cryptoType === 'symmetric' ? outputText : rsaOutputText}
                            className="w-full h-full bg-zinc-950/50 border border-zinc-800/80 text-emerald-400 rounded-xl p-4 text-sm focus:outline-none resize-none font-mono leading-relaxed"
                          />
                        </motion.div>
                      ) : (
                        <motion.div
                          key="empty"
                          initial={{ opacity: 0 }}
                          animate={{ opacity: 1 }}
                          className="flex-1 flex flex-col items-center justify-center text-center p-6 border-2 border-dashed border-zinc-800 rounded-xl"
                        >
                          <Shield className="w-12 h-12 text-zinc-800 mb-4" />
                          <p className="text-zinc-500 text-sm max-w-xs">
                            输入信息和相应的密钥后，结果将实时显示在这里。
                          </p>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                </>
              )}
            </div>
          </div>

        </div>
        
        {/* Footer */}
        <footer className="mt-12 text-center text-zinc-600 text-xs flex flex-col items-center justify-center gap-2">
          <div className="flex items-center gap-2">
            <Lock className="w-3 h-3" />
            <span>所有加密和解密过程均在您的浏览器本地完成，数据不会上传到任何服务器。</span>
          </div>
        </footer>
      </div>
    </div>
  );
}
