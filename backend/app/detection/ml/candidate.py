"""Offline supervised candidate. Only numeric tree nodes are retained."""
from app.detection.ml.features import FEATURE_NAMES


def fit_candidate(vectors, labels):
    from sklearn.tree import DecisionTreeClassifier

    if set(labels) != {0, 1}:
        raise ValueError("Both classes required")
    tree = DecisionTreeClassifier(max_depth=6, min_samples_leaf=3, random_state=42)
    tree.fit(vectors, labels)
    nodes = tree.tree_

    def export(i):
        if nodes.children_left[i] == -1:
            return int(nodes.value[i, 0].argmax())
        return [int(nodes.feature[i]), float(nodes.threshold[i]),
                export(nodes.children_left[i]), export(nodes.children_right[i])]

    return export(0)


def predict(node, vector):
    if len(vector) != len(FEATURE_NAMES) or any(type(x) is not int or x < 0 for x in vector):
        raise ValueError("Invalid counts")
    while isinstance(node, list):
        feature, threshold, left, right = node
        node = left if vector[feature] <= threshold else right
    return node
