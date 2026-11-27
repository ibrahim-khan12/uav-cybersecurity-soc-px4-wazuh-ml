"""Run after the source-notebook reproduction; keeps its outputs unchanged."""
from pathlib import Path
import gc, hashlib, json, shutil
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.preprocessing import StandardScaler

print('SUPPLEMENT: CSV-capture-separated binary evaluation, not a drone-ID holdout.')
BASE_RESULTS = RESULTS
SUPPLEMENT = BASE_RESULTS / 'capture_separated_supplement'
SUPPLEMENT.mkdir(exist_ok=True)
# One file is a capture group. No file is shared across training and testing.
# Class-stratified file assignment ensures the two-file Password Cracking class
# contributes one training file and one test file. Actual row ratio is recorded.
rng = np.random.default_rng(SEED)
groups = {}
for item in manifest['files']:
    groups.setdefault(Path(item['relative_path']).parts[0], []).append(item)
train_parts, test_parts, assignments = [], [], []
for label, items in sorted(groups.items()):
    items = sorted(items, key=lambda x: x['relative_path'])
    order = rng.permutation(len(items))
    n_test = min(len(items)-1, max(1, round(len(items)*0.2)))
    test_set = set(order[:n_test])
    for i, item in enumerate(items):
        frame = pd.read_csv(DATA/'new_feature_csv'/item['relative_path'])
        frame['binary_target'] = int(label != 'Regular')
        split = 'test' if i in test_set else 'train'
        (test_parts if split == 'test' else train_parts).append(frame)
        assignments.append({'file': item['relative_path'], 'label': label, 'split': split, 'rows': len(frame)})
train_raw = pd.concat(train_parts, ignore_index=True)
test_raw = pd.concat(test_parts, ignore_index=True)
del train_parts, test_parts, frame
gc.collect()
train_group_y = train_raw.pop('binary_target').to_numpy(np.int32)
test_group_y = test_raw.pop('binary_target').to_numpy(np.int32)
assert list(train_raw.columns) == feature_names == list(test_raw.columns)
assert not categorical, 'Portable export currently requires the actual numeric-only schema'
group_median = train_raw.median()
train_raw = train_raw.fillna(group_median)
test_raw = test_raw.fillna(group_median)
group_scaler = StandardScaler()
train_group_x = group_scaler.fit_transform(train_raw).astype(np.float32)
test_group_x = group_scaler.transform(test_raw).astype(np.float32)
del train_raw, test_raw
gc.collect()
fit_ids, val_ids = train_test_split(np.arange(len(train_group_y)), test_size=0.2,
    random_state=SEED, stratify=train_group_y)
# Reorder only the training portion so Keras' final 20% is a stratified validation set.
reorder = np.concatenate([fit_ids, val_ids])
train_group_x = train_group_x[reorder]
train_group_y = train_group_y[reorder]
group_protocol = {'name':'CSV-capture-separated binary supplement', 'seed':SEED,
    'assignments':assignments,'training_rows':len(train_group_y),'test_rows':len(test_group_y),
    'preprocessing_fit_scope':'training captures only',
    'validation':'stratified 20% of training rows; may share captures with gradient-training rows',
    'limitations':['CSV files are observable capture groups; independent drone identities are unavailable',
       'This is not an exact reproduction of the published day/drone/attack-family holdouts',
       'Source features retain absolute time and capture-dependent artifacts',
       'Research Tello captures do not validate PX4 attack detection']}
(SUPPLEMENT/'experimental-protocol.json').write_text(json.dumps(group_protocol,indent=2))
print(json.dumps({k:v for k,v in group_protocol.items() if k!='assignments'},indent=2))
tf.keras.utils.set_random_seed(SEED)
group_model = build_tslt(62)
group_model.compile(optimizer='adam',loss='binary_crossentropy',metrics=['accuracy'])
group_history = group_model.fit(train_group_x,train_group_y,epochs=20,batch_size=512,
    validation_split=0.2,callbacks=[tf.keras.callbacks.EarlyStopping(monitor='val_loss',patience=5,restore_best_weights=True),
    tf.keras.callbacks.CSVLogger(str(SUPPLEMENT/'epochs.csv'))],verbose=2)
group_model.save(SUPPLEMENT/'tslt_binary_capture_separated.keras')
RESULTS = SUPPLEMENT
group_metrics = save_evaluation('binary_capture_separated',group_model,group_history,
    train_group_x,train_group_y,test_group_x,test_group_y,['Regular','Attack'])
RESULTS = BASE_RESULTS
print('CAPTURE-SEPARATED EVALUATION COMPLETE')

# Export exact trained weights plus portable preprocessing. Numeric equivalence
# is checked against TensorFlow on held-out records before deployment.
PORTABLE = BASE_RESULTS/'portable'; PORTABLE.mkdir(exist_ok=True)
PORTABLE_SOURCE = '"""Portable inference for the trained 62-input TSLT model; no retraining."""\nimport json\nfrom pathlib import Path\nimport numpy as np\n\n\ndef forward(x, weights, epsilon=0.001, binary=True):\n    w = weights\n    x = np.asarray(x, dtype=np.float32)\n    z = np.maximum(x @ w[0] + w[1], 0).reshape(-1, 16, 8)\n    z = (z-z.mean(-1, keepdims=True)) / np.sqrt(z.var(-1, keepdims=True)+epsilon)\n    z = z*w[2]+w[3]\n    q = np.einsum(\'bti,ihd->bthd\', z, w[4])+w[5]\n    k = np.einsum(\'bti,ihd->bthd\', z, w[6])+w[7]\n    v = np.einsum(\'bti,ihd->bthd\', z, w[8])+w[9]\n    a = np.einsum(\'bthd,bshd->bhts\', q*0.5, k)\n    a -= a.max(-1, keepdims=True)\n    a = np.exp(a); a /= a.sum(-1, keepdims=True)\n    z = np.einsum(\'bhts,bshd->bthd\', a, v)\n    z = np.einsum(\'bthd,hdo->bto\', z, w[10])+w[11]\n    z = np.maximum(z.mean(1) @ w[12]+w[13], 0)\n    z = z @ w[14]+w[15]\n    if binary:\n        return 1/(1+np.exp(-np.clip(z, -80, 80)))\n    z -= z.max(-1, keepdims=True)\n    z = np.exp(z)\n    return z/z.sum(-1, keepdims=True)\n\n\nclass Predictor:\n    def __init__(self, folder, name=\'binary\'):\n        folder = Path(folder)\n        self.spec = json.loads((folder/(name+\'-portable.json\')).read_text())\n        arrays = np.load(folder/(name+\'-weights.npz\'), allow_pickle=False)\n        self.weights = [arrays[\'w\'+str(i)] for i in range(16)]\n        self.features = self.spec[\'features\']\n\n    def transform(self, frame):\n        if list(frame.columns) != self.features:\n            raise ValueError(\'Feature order must match the saved 62-column training schema\')\n        x = frame.to_numpy(dtype=np.float64)\n        if np.isinf(x).any():\n            raise ValueError(\'Infinite input feature values\')\n        x = np.where(np.isnan(x), np.asarray(self.spec[\'median\']), x)\n        return ((x-np.asarray(self.spec[\'mean\']))/np.asarray(self.spec[\'scale\'])).astype(np.float32)\n\n    def predict(self, frame):\n        x = self.transform(frame)\n        return forward(x, self.weights, self.spec[\'layer_norm_epsilon\'], self.spec[\'binary\'])\n'
exec(PORTABLE_SOURCE,globals())
portable_checks = []
for name, model, scaler_used, median_used, check_x, binary in [
    ('binary',binary_model,scaler,medians,X[test_b[:2048]],True),
    ('multiclass',multiclass_model,scaler,medians,X[test_indices[:2048]],False),
    ('binary_capture_separated',group_model,group_scaler,group_median,test_group_x[:2048],True)]:
    ws=model.get_weights()
    assert len(ws)==16, [w.shape for w in ws]
    np.savez_compressed(PORTABLE/(name+'-weights.npz'),**{'w'+str(i):w for i,w in enumerate(ws)})
    ln=next(layer for layer in model.layers if isinstance(layer,tf.keras.layers.LayerNormalization))
    spec={'name':name,'features':feature_names,'median':[float(median_used[c]) for c in feature_names],
       'mean':scaler_used.mean_.tolist(),'scale':scaler_used.scale_.tolist(),
       'layer_norm_epsilon':float(ln.epsilon),'binary':binary,'threshold':0.5,
       'classes':['Regular','Attack'] if binary else list(target_names),
       'source_model_sha256':hashlib.sha256((SUPPLEMENT/'tslt_binary_capture_separated.keras' if name=='binary_capture_separated' else BASE_RESULTS/('tslt_'+name+'_model.keras')).read_bytes()).hexdigest()}
    (PORTABLE/(name+'-portable.json')).write_text(json.dumps(spec,indent=2))
    actual=model.predict(check_x,batch_size=256,verbose=0)
    equivalent=forward(check_x,ws,ln.epsilon,binary)
    error=float(np.max(np.abs(actual-equivalent)))
    disagreement=int(np.sum((actual[:,0]>.5)!=(equivalent[:,0]>.5))) if binary else int(np.sum(actual.argmax(1)!=equivalent.argmax(1)))
    portable_checks.append({'model':name,'samples':len(check_x),'maximum_absolute_probability_error':error,'prediction_disagreements':disagreement})
    assert error<1e-4 and disagreement==0,portable_checks[-1]
    np.savez_compressed(PORTABLE/(name+'-equivalence.npz'),x=check_x,probabilities=actual)
(PORTABLE/'tslt_numpy.py').write_text(PORTABLE_SOURCE)
(PORTABLE/'equivalence-checks.json').write_text(json.dumps(portable_checks,indent=2))
print('PORTABLE INFERENCE VERIFIED:',json.dumps(portable_checks,indent=2))
artifact_manifest=[]
for p in sorted(BASE_RESULTS.rglob('*')):
    if p.is_file() and p.name!='complete-artifact-manifest.json':
        artifact_manifest.append({'file':str(p.relative_to(BASE_RESULTS)),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
(BASE_RESULTS/'complete-artifact-manifest.json').write_text(json.dumps(artifact_manifest,indent=2))
archive=shutil.make_archive(str(ROOT/('module4-complete-research-'+RUN_ID)),'zip',BASE_RESULTS)
print('ALL RESEARCH AND EXPORT STEPS COMPLETE:',archive)
from google.colab import files
files.download(archive)
