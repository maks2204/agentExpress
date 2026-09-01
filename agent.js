const daemon = require("./lib/frame/daemon.js");
const client = require("./lib/frame/client.js");
const proxy = require("./lib/frame/proxy.js");
const http = require("./lib/http");
const fs = require("fs");
const encoding = require("encoding");
const { algos } = require("dstucrypt-algos");
const jk = require("jkurwa");
const Certificate = jk.models.Certificate;
const Priv = jk.models.Priv;
const Box = jk.Box;

// jkurwa 1.22.x references its public API as a global while decoding JKS keys.
global.jk = jk;

  //EXPRESS JS
  const express = require('express')
  const app = express()
  const port = 3000
  
  //app.use(express.json({limit: '50MB'}));

  app.listen(port, () => {
    console.log(`Example app listening on port ${port}`)
  })

const io = {
  stdout: process.stdout,
  readFileSync: fs.readFileSync,
  writeFileSync: fs.writeFileSync,
};

function error(...all) {
  if (io.stderr) {
    all.forEach((path) => io.stderr.write(path));
  } else {
    console.error(...all);
  }
}

function info(...all) {
  console.log(...all);
}

class ReadFileError extends Error {
  constructor(filename, cause) {
    super(`Cannot read file "${filename}": ${cause.message}`);
    this.name = "ReadFileError";
    this.code = cause.code;
    this.filename = filename;
    this.cause = cause;
  }
}

function readFile(filename) {
  return new Promise((resolve, reject) => {
    fs.readFile(filename, (err, data) => {
      if (err) {
        console.error(`Cannot read file "${filename}":`, err);
        reject(new ReadFileError(filename, err));
        return;
      }

      resolve(data);
    });
  });
}

async function upload(filename, data, uploadUrl) {
  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
  };
  const uploadData = JSON.stringify([{
    fname: filename,
    contentBase64: data.toString('base64'),
  }]);
  const ret = await http.query_promise('POST', uploadUrl, headers, uploadData);
  console.log(ret.toString());
}
async function output(filename, data, isWin, uploadUrl) {
  if (typeof filename === "string" && filename !== "-") {
    io.writeFileSync(filename, data);
  } else {
    io.stdout.write(isWin ? encoding.convert(data, "utf-8", "cp1251") : data);
  }
}

function dateStr(d) {
  d = d || new Date();
  return d
    .toISOString()
    .replace(/[\-T:Z.]/g, "")
    .slice(0, 14);
}

function key_param_parse(key) {
  let pw;
  if (key.indexOf(":") !== -1) {
    pw = key.substr(key.indexOf(":") + 1);
    key = key.substr(0, key.indexOf(":"));
  }
  return {
    path: key,
    pw: pw,
  };
}

function tsp_arg(value) {
  if (value === true) {
    return "content";
  }
  return value;
}

function listOf(value) {
  if (!value) {
    return [];
  }
  if (Array.isArray(value)) {
    return value;
  }
  return [value];
}

async function get_local_box(key, cert, ca) {
  const box = new Box({ algo: algos(), query: http.query });
  const keyInfo = listOf(key).map(key_param_parse);
  for (let { path, pw } of keyInfo) {
    let buf = await readFile(path);
    box.load({ keyBuffers: [buf], password: pw });
  }
  for (let path of listOf(cert)) {
    let buf = await readFile(path);
    box.load({ certPem: buf });
  }
  if (ca) {
    let buf = await readFile(ca);
    box.loadCAs(buf);
  }

  return box;
}

app.post('/sign', express.json({ limit: '50MB' }), async (req, res) => {
  const requiredFields = ['keyname', 'certname', 'keypass', 'data'];
  const missingFields = requiredFields.filter(
    (field) => typeof req.body?.[field] !== 'string' || req.body[field].length === 0
  );
  if (missingFields.length > 0) {
    return res.status(400).json({
      error: `Missing or invalid string fields: ${missingFields.join(', ')}`,
    });
  }

  const argv = {
    sign: true,
    key: req.body.keyname + ':' + req.body.keypass,
    cert: req.body.certname,
    input: 'test.txt',
    output: 'test.txt.p7s',
    tax: false,
    tsp: 'signature',
    role: 'other',
    detached: false,
  };

  try {
    const box = await get_local_box(argv.key, argv.cert, argv.ca_path);

    const ret = await do_sc(
      argv.sign,
      argv.crypt,
      box,
      argv.input,
      argv.output,
      argv.upload_url,
      argv.recipient_cert,
      argv.edrpou,
      argv.email,
      argv.filename,
      argv.tax,
      argv.detached,
      argv.role,
      tsp_arg(argv.tsp),
      argv.ocsp,
      argv.include_chain,
      argv.encode_win,
      argv.time && Number(argv.time),
      res,
      req.body.data
    );

    return ret;
  } catch (e) {
    console.error(e);
    return res.status(500).json({
      error: e.message,
      stack: e.stack,
    });
  }
});

app.post('/unsign', express.json({ limit: '50MB' }), async (req, res) => {
  if (typeof req.body?.data !== 'string' || req.body.data.length === 0) {
    return res.status(400).json({ error: 'Missing or invalid string field: data' });
  }

  const argv = {
    ca_path: 'CACertificates.p7b',
    input: 'test.txt',
    output: 'test.txt.p7s',
    tsp: 'all',
    ocsp: 'lax',
  };

  try {
    const box = await get_local_box(argv.key, argv.cert, argv.ca_path);

    const ret = await do_parse(
      req.body.data,
      res,
      box,
      tsp_arg(argv.tsp),
      argv.ocsp
    );

    return ret;
  } catch (e) {
    console.error(e);
    return res.status(500).json({
      error: e.message,
      stack: e.stack,
    });
  }
});

async function do_sc(
  shouldSign,
  shouldCrypt,
  box,
  inputF,
  outputF,
  uploadUrl,
  certRecF,
  edrpou,
  email,
  filename,
  tax,
  detached,
  role,
  tsp,
  ocsp,
  includeChain,
  encode_win,
  time,
  res,
  dataToSign
) {
  //let content = await readFile(inputF);
  //let content = encoding.convert(dataToSign, "cp1251");
  let content = Buffer.from(dataToSign, 'base64');
  let cert_rcrypt;

  if (shouldCrypt) {
    let buf = await readFile(certRecF || shouldCrypt);
    cert_rcrypt = Certificate.from_asn1(buf).as_pem();
    shouldCrypt = true;
  }
  if (!box.keys[0].cert) {
    error('No certificate loaded for key 0, use --cert filename or --cert-fetch url');
    return;
  }

  const ipn_ext = box.keys[0].cert.extension.ipn;
  const subject = box.keys[0].cert.subject;

  let headers;
  if (email && tax) {
    console.log("FIRE");
    if (filename === undefined) {
      filename = inputF.replace(/\\/g, "/").split("/");
      filename = filename[filename.length - 1];
    }
    headers = {
      CERTYPE: "UA1",
      RCV_NAME: encoding.convert(subject.organizationName, "cp1251"),
      PRG_TYPE: "TRANSPORT GATE",
      PRG_VER: "1.0.0",
      SND_DATE: dateStr(),
      FILENAME: filename || inputF,
      EDRPOU: edrpou || ipn_ext.EDRPOU,
    };
    if (email) {
      headers.RCV_EMAIL = email;
    }
    if (encode_win) {
      headers.ENCODING = "WIN";
      content = encoding.convert(content, "cp1251");
    }
  }

  const pipe = [];
  if (shouldSign === true) {
    pipe.push({
      op: "sign",
      tax: Boolean(tax),
      detached: Boolean(detached),
      role: role,
      tsp: tsp,
      ocsp: ocsp,
      includeChain: includeChain,
      time: time,
    });
  }
  if (shouldCrypt === true) {
    pipe.push({
      op: "encrypt",
      forCert: cert_rcrypt,
      addCert: true,
      tax: Boolean(tax),
      role: role,
    });
    pipe.push({
      op: "sign",
      tax: Boolean(tax),
      detached: Boolean(detached),
      role: role,
      tsp: tsp,
      ocsp: ocsp,
      includeChain: includeChain,
      time: time,
    });
  }
  const tb = await box.pipe(content, pipe, headers);
  if (tb.error) {
    error("Error occured inside the pipeline.");
    return false;
  }
  res.status(200).json({base64: tb.toString("base64")});
  // if(uploadUrl) {
  //   await upload(filename, tb, uploadUrl);
  // } else {
  //   await output(outputF, tb, null, uploadUrl);
  // }
  return true;
}

async function do_parse(inputF, outputF, box, tsp, ocsp) {
  let content, content2;
  content = Buffer.from(inputF, "base64");
  // if (typeof inputF === "string") {
  //   content = await readFile(inputF);
  // } else if (inputF.length === 2) {
  //   content = await readFile(inputF[0]);
  //   content2 = await readFile(inputF[1]);
  // }

  const textinfo = await box.unwrap(content, content2, { tsp, ocsp });
  const rpipe = textinfo.pipe || [];

  let isWin = false;
  let unwrapError;
  rpipe.forEach(function (step) {
    const x = step.cert;
    const tr = (step.transport ? step.headers : {}) || {};
    if (step.error) {
      unwrapError = step;
      return;
    }
    if (tr.ENCODING === "WIN") {
      console.log("WINNNNN");
      isWin = true;
      Object.keys(tr).forEach((key) => {
        tr[key] = encoding.convert(tr[key], "utf8", "cp1251").toString();
      });
    }
    if (tr.SUBJECT) {
      info("Subject:", tr.SUBJECT);
    }
    if (tr.FILENAME) {
      info("Filename:", tr.FILENAME);
    }
    if (tr.EDRPOU) {
      info("Sent-By-EDRPOU:", tr.EDRPOU);
    }
    if (step.signed) {
      info("Signed-By:", x.subject.commonName || x.subject.organizationName);
      if (x.extension.ipn && x.extension.ipn.EDRPOU) {
        info("Signed-By-EDRPOU:", x.extension.ipn.EDRPOU);
      }
    }
    if (step.signed && !step.cert.verified) {
      info("Signer-Authentity:", "Not-Verified");
      info("Signer-Authentity-Reason:", "No CA list supplied");
    }
    if (step.ocsp) {
      for (let ocsp of step.ocsp) {
        info(
          "OCSP-Check:",
          ocsp.statusOk ? "OK" : ocsp.requestOk ? "Fail" : "Unknown",
          ocsp.isOcspStamp ? "Stamp" : "Online"
        );
        if (ocsp.hasOwnProperty("time")) {
          info("OCSP-Check-Time:", ocsp.time);
        }
      }
    }
    if (step.contentTime) {
      info("Content-Time-TSP:", step.contentTime / 1000);
    }
    if (step.tokenTime) {
      info("Signature-Time-TSP:", step.tokenTime / 1000);
    }
    if (step.signingTime) {
      info("Signature-Time:", step.signingTime / 1000);
    }

    if (step.enc) {
      info("Encrypted");
    }
  });

  if (unwrapError && outputF && typeof outputF.status === 'function') {
    const reason = unwrapError.broken_sign
      ? 'Signature does not match the signed content'
      : unwrapError.broken_cert
        ? 'Signer certificate verification failed'
        : 'Signature container could not be verified';
    const diagnostics = unwrapError.broken_sign
      ? diagnoseSignature(content, box)
      : undefined;
    error(
      `Error occurred during unwrap: ${unwrapError.error}. ${reason}`,
      diagnostics ? JSON.stringify(diagnostics) : ''
    );
    return outputF.status(422).json({
      error: unwrapError.error,
      reason,
      ...(diagnostics && { diagnostics }),
    });
  }

  if (!unwrapError && outputF !== null) {
    //await output(outputF, textinfo.content, isWin);
    outputF.status(200).json({base64: textinfo.content.toString("base64")});
  }

  return true;
}

function diagnoseSignature(content, box) {
  try {
    const message = new jk.models.Message(content);
    const lookupCert = (query) => box.lookupCert([], query);
    const algo = message.info?.signerInfos?.[0]?.digestAlgorithm?.algorithm;
    const hashes = box.algo.hashes || (box.algo.hash ? { Gost34311: box.algo.hash, Dstu4145le: box.algo.hash } : null);
    if (!hashes) {
      return { diagnosticError: 'No hash algorithms available in Box' };
    }
    const hashFn = algo ? hashes[algo] : null;
    if (!hashFn) {
      return { diagnosticError: `Unsupported digest algorithm: ${algo || 'unknown'}`, digestAlgorithm: algo };
    }
    let signer;
    try {
      signer = message.signer(lookupCert);
    } catch (e) {
      return { diagnosticError: e.message, digestAlgorithm: algo };
    }
    const hash = message.mhash(hashes);
    if (!hash) {
      return { diagnosticError: `Cannot compute mhash for algorithm: ${algo}`, digestAlgorithm: algo, mhashError: true };
    }
    const expectedContentDigest = message.pattrs.messageDigest;
    const actualContentDigest = hashFn(message.content);
    if (!expectedContentDigest || !actualContentDigest) {
      return { diagnosticError: 'Missing digest', digestAlgorithm: algo };
    }
    return {
      digestAlgorithm: algo,
      contentLength: message.content.length,
      expectedContentDigest: expectedContentDigest.toString('hex'),
      actualContentDigest: actualContentDigest.toString('hex'),
      reversedContentDigestValid: expectedContentDigest.equals(
        Buffer.from(actualContentDigest).reverse()
      ),
      contentDigestValid: expectedContentDigest.equals(actualContentDigest),
      signingTimeValid: message.verifySigningTime(
        message.pattrs.signingTime,
        lookupCert
      ),
      cryptographicSignatureValid: signer.pubkey.verify(
        hash,
        message.signature,
        'le'
      ),
    };
  } catch (diagnosticError) {
    return { diagnosticError: diagnosticError.message };
  }
}

async function unprotect(key, outputF) {
  key = key_param_parse(key);
  const buf = fs.readFileSync(key.path);
  const store = Priv.from_protected(buf, key.pw, algos());

  for(let key of store.keys) {
    await output(outputF, key.as_pem());
  }

  return true;
}

async function main(argv, setIo) {
  let ret = false;
  setIo && Object.assign(io, setIo);

  jk.Curve.only_known = argv.only_known;

  if (argv.unprotect) {
    return await unprotect(argv.key, argv.output);
  }

  let box;
  if (argv.connect) {
    box = await client.remoteBox(argv); 
} else {
    box = await get_local_box(argv.key, argv.cert, argv.ca_path);
  }

  let certFetch = argv['cert-fetch'];
  if (certFetch) {
    let urls = [];
    if (typeof certFetch === 'string') {
      urls = [certFetch];
    } else if (Array.isArray(certFetch)) {
      urls = certFetch;
    }
    await box.findCertsCmp(urls);
  }

  if (argv.sign || argv.crypt) {
    if (argv.crypt === true && !argv.recipient_cert) {
      return error(
        "Please specify recipient certificate for encryption mode: --crypt filename.cert"
      );
    }
    console.log(argv);
    ret = await do_sc(
      argv.sign,
      argv.crypt,
      box,
      argv.input,
      argv.output,
      argv.upload_url,
      argv.recipient_cert,
      argv.edrpou,
      argv.email,
      argv.filename,
      argv.tax,
      argv.detached,
      argv.role,
      tsp_arg(argv.tsp),
      argv.ocsp,
      argv.include_chain,
      argv.encode_win,
      argv.time && Number(argv.time)
    );
  }

  if (argv.decrypt || argv.verify) {
    ret = await do_parse(
      argv.input || argv.decrypt || argv.verify,
      argv.verify ? null : argv.output,
      box,
      tsp_arg(argv.tsp),
      argv.ocsp
    );
  }

  if (argv.agent && !argv.connect) {
    return daemon.start({
      box,
      silent: argv.silent,
      bind: argv.bind,
      tcp: argv.tcp,
      ca: argv.ca_path,
      key: argv.connect_key,
      keep_alive: argv.keep_alive,
    });
  }

  if (argv.proxy) {
    return proxy.start({
      host: argv.proxy === true ? '::' : argv.proxy,
      silent: argv.silent,
      bind: argv.bind,
      key: argv.connect_key,
      ports: argv.ports,
    });
  }

  if (box && box.sock) {
    box.sock.destroy();
  }

  return ret;
}

module.exports = { main, ReadFileError };
