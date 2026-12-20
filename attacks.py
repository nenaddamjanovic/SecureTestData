"""Napadi rade nad objavljenim poljima; originalni ID služi samo odvojenom ocenjivanju."""

from collections import Counter, defaultdict
import hashlib


def generalize(value,rule):
    method=rule['method']
    if method=='year':return value[:4]
    if method=='year_band':
        year=int(value[:4]);start=max(1,year//rule['width']*rule['width'])
        return f"{start}-{min(9999,start+rule['width']-1)}"
    if method=='group':return rule['values'].get(value,'[UNKNOWN]')
    return value


def linkage_attack(released,auxiliary,identity,ground_truth,rules):
    fields=[]
    for field in ['date_of_birth','city','gender']:
        method=rules[field]['rule']['method'] if rules else 'keep'
        if released and field in released[0] and method in ['keep','year','year_band','group','shuffle']:
            fields.append(field)
    buckets=defaultdict(list)
    for person in auxiliary:
        key=[]
        for field in fields:
            key.append(generalize(person[field],rules[field]['rule']) if rules else person[field])
        buckets[tuple(key)].append(person[identity])
    guesses=0;correct=0;candidates=0
    for row in released:
        key=tuple(row[field] for field in fields)
        options=buckets.get(key,[])
        candidates+=len(options)
        if len(options)==1:
            guesses+=1
            if options[0]==ground_truth[row[identity]]:correct+=1
    count=len(released)
    return {'correct':correct,'guesses':guesses,'records':count,
            'success_rate':correct/count,'precision':correct/guesses if guesses else None,
            'mean_candidates':candidates/count,'used_fields':fields}


def aggregate_profiles(details,identity,category,measure):
    groups=defaultdict(list)
    for row in details:
        groups[row[identity]].append((row[category],float(row[measure])))
    result={}
    for key,values in groups.items():
        result[key]=tuple(sorted(values))
    return result


def profile_linkage(released_people,released_details,original_details,identity,category,measure,ground_truth):
    # Pretpostavka: pomoćna evidencija sadrži identitete i tačne profile ocena ili kupovina.
    external=aggregate_profiles(original_details,identity,category,measure)
    released=aggregate_profiles(released_details,identity,category,measure)
    buckets=defaultdict(list)
    for original,profile in external.items():buckets[profile].append(original)
    correct=0;guesses=0
    for person in released_people:
        token=person[identity];options=buckets.get(released.get(token),[])
        if len(options)==1:
            guesses+=1
            if options[0]==ground_truth[token]:correct+=1
    return {'correct':correct,'guesses':guesses,'records':len(released_people),
            'success_rate':correct/len(released_people),'precision':correct/guesses if guesses else None,
            'assumption':'Attacker knows exact subject/grade or product/amount profiles for the target population.'}


def frequency_attack(released,auxiliary,identity,ground_truth,method):
    if method!='hmac':
        return {'applicable':False,'accuracy':None,'reason':'This attack targets deterministically tokenized city categories only.'}
    masked_counts=Counter(row['city'] for row in released)
    known_counts=Counter(row['city'] for row in auxiliary)
    if len(masked_counts)!=len(known_counts) or len(set(masked_counts.values()))!=len(masked_counts) or len(set(known_counts.values()))!=len(known_counts):
        return {'applicable':True,'accuracy':None,'reason':'Rank attack abstains when cardinalities differ or frequency ranks tie.'}
    masked=sorted(masked_counts,key=masked_counts.get,reverse=True)
    known=sorted(known_counts,key=known_counts.get,reverse=True)
    guessed=dict(zip(masked,known))
    truth={row[identity]:row['city'] for row in auxiliary}
    correct=0
    for row in released:
        if guessed[row['city']]==truth[ground_truth[row[identity]]]:correct+=1
    return {'applicable':True,'accuracy':correct/len(released),'correct':correct,'records':len(released),
            'assumption':'Auxiliary city frequencies match this target population; ranks are distinct.'}


def salted_dictionary_attack(released,identity,ground_truth,public_salt,candidate_ids):
    # Napadač daje kandidate, npr. poznat raspon brojeva; nema tajnog ključa.
    guesses={}
    salt=bytes.fromhex(public_salt)
    for candidate in candidate_ids:
        guesses['sha_'+hashlib.sha256(salt+candidate.encode()).hexdigest()]=candidate
    correct=0
    for row in released:
        if guesses.get(row[identity])==ground_truth[row[identity]]:correct+=1
    return {'success_rate':correct/len(released),'correct':correct,'candidate_count':len(candidate_ids),
            'assumption':'Public salt and a candidate ID range containing the true IDs are known.'}
