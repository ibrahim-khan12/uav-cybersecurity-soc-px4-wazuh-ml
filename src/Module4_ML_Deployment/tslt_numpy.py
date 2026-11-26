"""Portable inference for the trained 62-input TSLT model; no retraining."""
import json
from pathlib import Path
import numpy as np


def forward(x, weights, epsilon=0.001, binary=True):
    w = weights
    x = np.asarray(x, dtype=np.float32)
    z = np.maximum(x @ w[0] + w[1], 0).reshape(-1, 16, 8)
    z = (z-z.mean(-1, keepdims=True)) / np.sqrt(z.var(-1, keepdims=True)+epsilon)
    z = z*w[2]+w[3]
    q = np.einsum('bti,ihd->bthd', z, w[4])+w[5]
    k = np.einsum('bti,ihd->bthd', z, w[6])+w[7]
    v = np.einsum('bti,ihd->bthd', z, w[8])+w[9]
    a = np.einsum('bthd,bshd->bhts', q*0.5, k)
    a -= a.max(-1, keepdims=True)
    a = np.exp(a); a /= a.sum(-1, keepdims=True)
    z = np.einsum('bhts,bshd->bthd', a, v)
    z = np.einsum('bthd,hdo->bto', z, w[10])+w[11]
    z = np.maximum(z.mean(1) @ w[12]+w[13], 0)
    z = z @ w[14]+w[15]
    if binary:
        return 1/(1+np.exp(-np.clip(z, -80, 80)))
    z -= z.max(-1, keepdims=True)
    z = np.exp(z)
    return z/z.sum(-1, keepdims=True)


class Predictor:
    def __init__(self, folder, name='binary'):
        folder = Path(folder)
        self.spec = json.loads((folder/(name+'-portable.json')).read_text())
        arrays = np.load(folder/(name+'-weights.npz'), allow_pickle=False)
        self.weights = [arrays['w'+str(i)] for i in range(16)]
        self.features = self.spec['features']

    def transform(self, frame):
        if list(frame.columns) != self.features:
            raise ValueError('Feature order must match the saved 62-column training schema')
        x = frame.to_numpy(dtype=np.float64)
        if np.isinf(x).any():
            raise ValueError('Infinite input feature values')
        x = np.where(np.isnan(x), np.asarray(self.spec['median']), x)
        return ((x-np.asarray(self.spec['mean']))/np.asarray(self.spec['scale'])).astype(np.float32)

    def predict(self, frame):
        x = self.transform(frame)
        return forward(x, self.weights, self.spec['layer_norm_epsilon'], self.spec['binary'])
