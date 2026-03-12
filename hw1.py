import bcrypt
import json
import os

#I use JSON file to store the created passwords. 
DB_FILE = 'users.json'

#hashing function that uses a SALT
def hash_password(plain_password: str) -> str:
    """Hashes a password using bcrypt (which automatically applies a salt)."""
    password_bytes = plain_password.encode('utf-8')
    salt = bcrypt.gensalt() 
    hashed_bytes = bcrypt.hashpw(password_bytes, salt)
    
    #return as a string so it can be saved in the JSON file
    return hashed_bytes.decode('utf-8')

#storing the HASHED results.
def register_user(username: str, plain_password: str):
    """Hashes the password and saves the user to the JSON file."""
    hashed_result = hash_password(plain_password)
    
    if os.path.exists(DB_FILE):
        with open(DB_FILE, 'r') as file:
            users = json.load(file)
    else:
        users = {}
        
    #store the hashed result for the user
    users[username] = hashed_result
    
    #save
    with open(DB_FILE, 'w') as file:
        json.dump(users, file, indent=4)
    print(f"User '{username}' registered successfully!")

#hash the input, compare it to the stored hash, return true/false
def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Compares a plain password against a stored bcrypt hash."""
    password_bytes = plain_password.encode('utf-8')
    hash_bytes = stored_hash.encode('utf-8')
    
    #here bcrypt.checkpw automatically extracts the salt from the stored_hash, 
    #hashes the plain_password with it, and does a secure comparison!
    return bcrypt.checkpw(password_bytes, hash_bytes)


def login(username: str, plain_password: str):
    """Checks if a user exists and verifies their password."""
    #read the database
    if not os.path.exists(DB_FILE):
        print("Database not found. Please register a user first.")
        return
        
    with open(DB_FILE, 'r') as file:
        users = json.load(file)
        
    #here check if user exists
    if username not in users:
        print("User not found.")
        return
    
    #get the stored hash
    stored_hash = users[username]
    
    # Run the comparison function
    is_match = verify_password(plain_password, stored_hash)
    if is_match:
        print("user authenticated")
    else:
        print("authentication failed")

if __name__ == "__main__":
    print("--- Registering a new user ---")
    register_user("admin", "MySuperSecretPassword123")
    register_user("john_doe", "PizzaLover99!")
    register_user("sally_smith", "SecurePass2026")
    
    print("\n--- Attempting Login with WRONG password ---")
    login("admin", "WrongPassword")
    login("sally_smith", "WrongPass")
    
    print("\n--- Attempting Login with CORRECT password ---")
    login("admin", "MySuperSecretPassword123")
    login("john_doe", "PizzaLover99!")