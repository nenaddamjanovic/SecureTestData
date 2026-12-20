"""Dva sintetička domena za ponovljive eksperimente; nema stvarnih osoba."""

import random
from datetime import date

NAMES = ["Ana Novak", "Marko Petrovic", "Nina Horvat", "Luka Kovac", "Sara Vidmar"]
CITIES = ["Ljubljana", "Maribor", "Celje", "Kranj", "Koper"]
REGIONS = {"Ljubljana": "Central", "Kranj": "Central", "Maribor": "East", "Celje": "East", "Koper": "West"}
SUBJECTS = ["Mathematics", "English", "Science", "History", "Art"]


def schema(domain):
    if domain == "school":
        return "students", "student_id", "grades", "grade"
    if domain == "customers":
        return "customers", "customer_id", "orders", "amount"
    raise ValueError("Unknown lab domain")


def generate_lab(domain="school", size=250, seed=42):
    if type(size) is not int or not 40 <= size <= 2000:
        raise ValueError("Lab size must be 40 to 2000")
    parent, identity, child, measure = schema(domain)
    rng = random.Random(seed)
    people = []
    details = []
    for number in range(size):
        name = NAMES[rng.randrange(len(NAMES))]
        city = rng.choices(CITIES, weights=[50, 23, 14, 8, 5])[0]
        year = rng.randrange(2007, 2017) if domain == "school" else rng.randrange(1960, 2006)
        birthday = date(year, rng.randrange(1,13), rng.randrange(1,29)).isoformat()
        person_id = str(10000000 + number)
        gender = rng.choice(["F", "M"])
        email = f"person{number:05d}@example.test"
        phone = f"+386 40 {number//1000:03d} {number%1000:03d}"
        level = rng.randrange(1,6)
        if domain == "school":
            values = []
            for index, subject in enumerate(SUBJECTS):
                value = max(1,min(5,level + rng.choice([-1,0,0,1])))
                values.append(value)
                details.append({"grade_id": str(number*5+index+1), identity: person_id,
                                "subject": subject, measure: str(value)})
            average = sum(values)/len(values)
            sensitive = "needs_support" if average < 2.8 else "standard"
        else:
            total = 0
            for index in range(3):
                value = round(20 + level*24 + rng.randrange(-15,16),2)
                total += value
                details.append({"order_id": str(number*3+index+1), identity: person_id,
                                "product": ["Book","Device","Service"][index], measure: f"{value:.2f}"})
            sensitive = "high_value" if total >= 300 else "standard"
        # Korelacija je namerno konstruisana da pokaže granicu maskiranja identiteta.
        first,last = name.split(" ",1)
        people.append({identity: person_id, "first_name": first, "last_name": last,
                       "email": email, "phone": phone, "date_of_birth": birthday,
                       "city": city, "gender": gender, "sensitive": sensitive,
                       "notes": f"Contact {name} via {email} or {phone}."})
    return {parent: people, child: details}


if __name__=='__main__':
    import argparse
    from pathlib import Path
    from dataset import write_csv
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain',choices=['school','customers'],default='customers')
    parser.add_argument('--size',type=int,default=100)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    try:
        data=generate_lab(args.domain,args.size)
        args.output.mkdir(parents=True,exist_ok=False)
        for table,rows in data.items():write_csv(args.output/(table+'.csv'),rows)
        print('Synthetic source CSV created.')
    except (OSError,ValueError) as error:parser.exit(1,f'Error: {error}\n')
