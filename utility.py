"""Statistička/poslovna korisnost i odvojena ML procena sa fiksnom podelom podataka."""

from collections import Counter,defaultdict
import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from lab_data import schema


def feature_rows(people,details,domain):
    parent,identity,child,measure=schema(domain)
    totals=defaultdict(list)
    for row in details:totals[row[identity]].append(float(row[measure]))
    result={}
    for row in people:
        values=totals[row[identity]]
        birthday=row.get('date_of_birth','')
        year=float(birthday[:4]) if birthday[:4].isdigit() else 0
        result[row[identity]]={'birth_year':year,'city':row.get('city','[MISSING]'),
            'gender':row.get('gender','[MISSING]'),'record_average':float(np.mean(values)),
            'record_total':float(np.sum(values))}
    return result


def statistical_utility(original,masked,mapping,domain):
    parent,identity,child,measure=schema(domain)
    values_a=[float(row[measure]) for row in original[child]]
    values_b=[float(row[measure]) for row in masked[child]]
    bins=np.arange(.5,6,1) if domain=='school' else np.array([0,40,70,100,130,160,10000])
    a=np.histogram(values_a,bins=bins)[0]/len(values_a)
    b=np.histogram(values_b,bins=bins)[0]/len(values_b)
    refs={row[identity] for row in masked[parent]}
    business_a=feature_rows(original[parent],original[child],domain)
    business_b=feature_rows(masked[parent],masked[child],domain)
    preserved=0
    for original_id,token in mapping.items():
        if abs(business_a[original_id]['record_average']-business_b[token]['record_average']) < 1e-8:preserved+=1
    return {'parent_count_preserved':len(original[parent])==len(masked[parent]),
        'child_count_preserved':len(original[child])==len(masked[child]),
        'all_links_valid':all(row[identity] in refs for row in masked[child]),
        'mean_original':float(np.mean(values_a)),'mean_masked':float(np.mean(values_b)),
        'mean_absolute_error':abs(float(np.mean(values_a))-float(np.mean(values_b))),
        'distribution_tv':float(np.abs(a-b).sum()/2),
        'per_person_average_preserved_rate':preserved/len(mapping),
        'histogram_original':a.tolist(),'histogram_masked':b.tolist(),
        'retained_columns':len(masked[parent][0]),'source_columns':len(original[parent][0])}


def ml_evaluation(original,masked,mapping,domain):
    parent,identity,child,measure=schema(domain)
    people=original[parent]
    original_features=feature_rows(people,original[child],domain)
    masked_features=feature_rows(masked[parent],masked[child],domain)
    ids=[row[identity] for row in people]
    train,test=train_test_split(np.arange(len(ids)),test_size=.3,random_state=42)
    features_a=[original_features[x] for x in ids]
    features_b=[masked_features[mapping[x]] for x in ids]
    sensitive=[row['sensitive'] for row in people]
    # Poslovni cilj dolazi iz izvornih ocena/narudžbina, a ne iz maskiranih vrednosti.
    threshold=3 if domain=='school' else 300
    business=[int(original_features[x]['record_average' if domain=='school' else 'record_total']>=threshold) for x in ids]
    vectorizer=DictVectorizer(sparse=False)
    x_train=vectorizer.fit_transform([features_a[i] for i in train])
    x_masked_test=vectorizer.transform([features_b[i] for i in test])
    attacker=DecisionTreeClassifier(max_depth=3,random_state=42)
    attacker.fit(x_train,[sensitive[i] for i in train])
    inference=attacker.predict(x_masked_test)
    majority=Counter(sensitive[i] for i in train).most_common(1)[0][0]
    # Model korisnosti treniramo na maskiranom trening skupu; test osobe ostaju odvojene.
    utility_vectorizer=DictVectorizer(sparse=False)
    x_train_b=utility_vectorizer.fit_transform([features_b[i] for i in train])
    model=DecisionTreeClassifier(max_depth=3,random_state=42)
    model.fit(x_train_b,[business[i] for i in train])
    prediction=model.predict(utility_vectorizer.transform([features_b[i] for i in test]))
    groups={}
    for group in ['F','M']:
        selected=[j for j,i in enumerate(test) if people[i]['gender']==group]
        if selected:
            groups[group]={'count':len(selected),'accuracy':float(np.mean([prediction[j]==business[test[j]] for j in selected]))}
    accuracies=[x['accuracy'] for x in groups.values()]
    return {'inference_accuracy':float(accuracy_score([sensitive[i] for i in test],inference)),
        'inference_majority_baseline':float(np.mean([sensitive[i]==majority for i in test])),
        'business_ml_accuracy':float(accuracy_score([business[i] for i in test],prediction)),
        'business_groups':groups,'business_accuracy_gap':max(accuracies)-min(accuracies) if len(accuracies)>1 else None,
        'train_records':len(train),'test_records':len(test),'split_seed':42,
        'warning':'Small synthetic sample; accuracy gaps are descriptive, not a fairness conclusion. Correlations are intentionally constructed.'}
