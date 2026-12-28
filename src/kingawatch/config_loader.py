import json


def load_rules(filepath):
    with open(filepath, "r") as file:
        rules = json.load(file)

    return rules


if __name__ == "__main__":
    rules = load_rules("config/rules.json")

    print(rules)
    print("Brute-force threshold:", rules["brute_force"]["threshold"])
    print("Detection window:", rules["brute_force"]["window_minutes"])
