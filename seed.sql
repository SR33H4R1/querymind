-- Demo schema + data so the API returns real results out of the box.
CREATE TABLE customers (
    id          SERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    country     TEXT NOT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT now()
);

CREATE TABLE products (
    id        SERIAL PRIMARY KEY,
    name      TEXT NOT NULL,
    category  TEXT NOT NULL,
    price     NUMERIC(10, 2) NOT NULL
);

CREATE TABLE orders (
    id           SERIAL PRIMARY KEY,
    customer_id  INTEGER NOT NULL REFERENCES customers(id),
    product_id   INTEGER NOT NULL REFERENCES products(id),
    quantity     INTEGER NOT NULL,
    total        NUMERIC(10, 2) NOT NULL,
    ordered_at   TIMESTAMP NOT NULL DEFAULT now()
);

INSERT INTO customers (name, country) VALUES
    ('Aisha Khan',  'India'),
    ('John Carter', 'USA'),
    ('Mei Lin',     'Singapore'),
    ('Carlos Diaz', 'Spain');

INSERT INTO products (name, category, price) VALUES
    ('Wireless Mouse',      'Electronics', 19.99),
    ('Mechanical Keyboard', 'Electronics', 79.50),
    ('Coffee Mug',          'Home',         9.00),
    ('Notebook',            'Stationery',   4.50);

INSERT INTO orders (customer_id, product_id, quantity, total) VALUES
    (1, 1, 2, 39.98),
    (1, 2, 1, 79.50),
    (2, 3, 4, 36.00),
    (3, 4, 10, 45.00),
    (4, 1, 1, 19.99),
    (2, 2, 2, 159.00);
