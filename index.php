<?php
session_start();
require_once 'db_connect.php';

// Enable error logging
ini_set('log_errors', 1);
ini_set('error_log', 'php_errors.log');

// Handle AJAX actions
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    header('Content-Type: application/json');
    
    // Login action
    if ($_POST['action'] === 'login') {
        $email = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL);
        $password = $_POST['password'];
        
        if (empty($email) || empty($password)) {
            error_log("Login failed: Email or password missing");
            echo json_encode(['success' => false, 'message' => 'Please provide email and password']);
            exit;
        }

        try {
            $stmt = $conn->prepare("SELECT id, name, password FROM users WHERE email = ?");
            if (!$stmt) {
                error_log("Login failed: Prepare statement error - " . $conn->error);
                echo json_encode(['success' => false, 'message' => 'Database error']);
                exit;
            }
            $stmt->bind_param("s", $email);
            if (!$stmt->execute()) {
                error_log("Login failed: Execute query error - " . $stmt->error);
                echo json_encode(['success' => false, 'message' => 'Database query error']);
                exit;
            }
            $result = $stmt->get_result();
            $user = $result->fetch_assoc();
            $stmt->close();

            if ($user && password_verify($password, $user['password'])) {
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['user_email'] = $email;
                $_SESSION['user_name'] = $user['name'];
                error_log("Login successful for user: $email");
                echo json_encode(['success' => true, 'message' => 'Login successful']);
            } else {
                error_log("Login failed: Invalid credentials for email: $email");
                echo json_encode(['success' => false, 'message' => 'Invalid email or password']);
            }
        } catch (Exception $e) {
            error_log("Login exception: " . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Server error']);
        }
        exit;
    }

    // Register action
    if ($_POST['action'] === 'register') {
        $name = filter_input(INPUT_POST, 'name', FILTER_SANITIZE_STRING);
        $email = filter_input(INPUT_POST, 'email', FILTER_SANITIZE_EMAIL);
        $password = $_POST['password'];
        
        if (empty($name) || empty($email) || empty($password)) {
            error_log("Register failed: Missing fields");
            echo json_encode(['success' => false, 'message' => 'All fields are required']);
            exit;
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            error_log("Register failed: Invalid email format - $email");
            echo json_encode(['success' => false, 'message' => 'Invalid email format']);
            exit;
        }

        try {
            $stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
            if (!$stmt) {
                error_log("Register failed: Prepare statement error - " . $conn->error);
                echo json_encode(['success' => false, 'message' => 'Database error']);
                exit;
            }
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $result = $stmt->get_result();
            
            if ($result->num_rows > 0) {
                error_log("Register failed: Email already exists - $email");
                echo json_encode(['success' => false, 'message' => 'Email already registered']);
                $stmt->close();
                exit;
            }
            $stmt->close();

            $password_hash = password_hash($password, PASSWORD_DEFAULT);
            $stmt = $conn->prepare("INSERT INTO users (name, email, password) VALUES (?, ?, ?)");
            if (!$stmt) {
                error_log("Register failed: Prepare insert statement error - " . $conn->error);
                echo json_encode(['success' => false, 'message' => 'Database error']);
                exit;
            }
            $stmt->bind_param("sss", $name, $email, $password_hash);
            if ($stmt->execute()) {
                $_SESSION['user_id'] = $conn->insert_id;
                $_SESSION['user_email'] = $email;
                $_SESSION['user_name'] = $name;
                error_log("Register successful for user: $email");
                echo json_encode(['success' => true, 'message' => 'Registration successful']);
            } else {
                error_log("Register failed: Insert error - " . $stmt->error);
                echo json_encode(['success' => false, 'message' => 'Registration failed']);
            }
            $stmt->close();
        } catch (Exception $e) {
            error_log("Register exception: " . $e->getMessage());
            echo json_encode(['success' => false, 'message' => 'Server error']);
        }
        exit;
    }

    // Logout action
    if ($_POST['action'] === 'logout') {
        session_unset();
        session_destroy();
        error_log("Logout successful");
        echo json_encode(['success' => true, 'message' => 'Logged out successfully']);
        exit;
    }

    // Add to cart with stock check
    if ($_POST['action'] === 'add_to_cart') {
        if (!isset($_SESSION['user_id'])) {
            echo json_encode(['success' => false, 'message' => 'Please login to add items to cart']);
            exit;
        }

        $product_id = (int)$_POST['product_id'];
        $quantity = (int)$_POST['quantity'];
        
        $stmt = $conn->prepare("SELECT * FROM products WHERE id = ? AND stock >= ?");
        $stmt->bind_param("ii", $product_id, $quantity);
        $stmt->execute();
        $product = $stmt->get_result()->fetch_assoc();
        
        if ($product) {
            $new_stock = $product['stock'] - $quantity;
            $stmt = $conn->prepare("UPDATE products SET stock = ? WHERE id = ?");
            $stmt->bind_param("ii", $new_stock, $product_id);
            $stmt->execute();
            $stmt->close();

            if (!isset($_SESSION['cart'])) {
                $_SESSION['cart'] = [];
            }
            if (isset($_SESSION['cart'][$product_id])) {
                $_SESSION['cart'][$product_id]['quantity'] += $quantity;
            } else {
                $_SESSION['cart'][$product_id] = [
                    'name' => $product['name'],
                    'price' => $product['price'],
                    'quantity' => $quantity,
                    'image' => $product['image']
                ];
            }
            echo json_encode(['success' => true, 'cart_count' => count($_SESSION['cart'])]);
        } else {
            echo json_encode(['success' => false, 'message' => 'Product not available or insufficient stock']);
        }
        exit;
    }

    // Remove from cart with stock restore
    if ($_POST['action'] === 'remove_from_cart') {
        $product_id = (int)$_POST['product_id'];
        if (isset($_SESSION['cart'][$product_id])) {
            $quantity = $_SESSION['cart'][$product_id]['quantity'];
            $stmt = $conn->prepare("UPDATE products SET stock = stock + ? WHERE id = ?");
            $stmt->bind_param("ii", $quantity, $product_id);
            $stmt->execute();
            $stmt->close();
            unset($_SESSION['cart'][$product_id]);
        }
        echo json_encode(['success' => true, 'cart_count' => count($_SESSION['cart'])]);
        exit;
    }

    // Checkout
    if ($_POST['action'] === 'checkout') {
        if (!isset($_SESSION['user_id'])) {
            echo json_encode(['success' => false, 'message' => 'Please login to checkout']);
            exit;
        }

        $customer_name = filter_input(INPUT_POST, 'customer_name', FILTER_SANITIZE_STRING);
        $customer_email = filter_input(INPUT_POST, 'customer_email', FILTER_SANITIZE_EMAIL);
        $payment_method = filter_input(INPUT_POST, 'payment_method', FILTER_SANITIZE_STRING);

        if (empty($customer_name) || empty($customer_email) || !filter_var($customer_email, FILTER_VALIDATE_EMAIL)) {
            echo json_encode(['success' => false, 'message' => 'Please provide valid name and email']);
            exit;
        } elseif (empty($_SESSION['cart'])) {
            echo json_encode(['success' => false, 'message' => 'Your cart is empty']);
            exit;
        } elseif (!in_array($payment_method, ['Mobile Money', 'Card', 'Cash on Delivery'])) {
            echo json_encode(['success' => false, 'message' => 'Please select a valid payment method']);
            exit;
        }

        $total = 0;
        foreach ($_SESSION['cart'] as $item) {
            $total += $item['price'] * $item['quantity'];
        }

        $stmt = $conn->prepare("INSERT INTO orders (customer_name, customer_email, total, payment_method) VALUES (?, ?, ?, ?)");
        $stmt->bind_param("ssds", $customer_name, $customer_email, $total, $payment_method);
        $stmt->execute();
        $order_id = $conn->insert_id;
        $stmt->close();

        foreach ($_SESSION['cart'] as $product_id => $item) {
            $stmt = $conn->prepare("INSERT INTO order_items (order_id, product_id, quantity, price) VALUES (?, ?, ?, ?)");
            $stmt->bind_param("iiid", $order_id, $product_id, $item['quantity'], $item['price']);
            $stmt->execute();
            $stmt->close();
        }

        $_SESSION['cart'] = [];
        echo json_encode(['success' => true, 'message' => "Order placed successfully! Order ID: $order_id"]);
        exit;
    }

    // View orders
    if ($_POST['action'] === 'view_orders') {
        $customer_email = filter_input(INPUT_POST, 'customer_email', FILTER_SANITIZE_EMAIL);
        if (empty($customer_email) || !filter_var($customer_email, FILTER_VALIDATE_EMAIL)) {
            echo json_encode(['success' => false, 'message' => 'Please provide a valid email']);
            exit;
        }

        $stmt = $conn->prepare("SELECT o.id, o.total, o.order_date, o.payment_method, GROUP_CONCAT(p.name) as items
                                FROM orders o
                                JOIN order_items oi ON o.id = oi.order_id
                                JOIN products p ON oi.product_id = p.id
                                WHERE o.customer_email = ?
                                GROUP BY o.id");
        $stmt->bind_param("s", $customer_email);
        $stmt->execute();
        $result = $stmt->get_result();
        $orders = $result->fetch_all(MYSQLI_ASSOC);
        $stmt->close();

        echo json_encode(['success' => true, 'orders' => $orders]);
        exit;
    }

    // Get all available products
    if ($_POST['action'] === 'get_products') {
        $stmt = $conn->prepare("SELECT id, name, price, stock, image, category, description, seasonal FROM products WHERE stock > 0");
        $stmt->execute();
        $result = $stmt->get_result();
        $products = $result->fetch_all(MYSQLI_ASSOC);
        $stmt->close();
        echo json_encode(['success' => true, 'products' => $products]);
        exit;
    }
}

// Determine the page to display
$page = isset($_GET['page']) ? $_GET['page'] : 'home';
$categories = [
    'Fruits',
    'Vegetables',
    'Dairy',
    'Grains',
    'Pantry Staples',
    'Beverages',
    'Snacks & Sweets',
    'Frozen & Perishable Goods',
    'Organic & Specialty Products',
    'Household & Miscellaneous'
];
$products_by_category = [];

if ($page === 'products') {
    foreach ($categories as $category) {
        $stmt = $conn->prepare("SELECT id, name, price, stock, image, description, seasonal FROM products WHERE category = ? AND stock > 0");
        $stmt->bind_param("s", $category);
        $stmt->execute();
        $result = $stmt->get_result();
        $products_by_category[$category] = $result->fetch_all(MYSQLI_ASSOC);
        $stmt->close();
    }
}

// Handle AJAX content requests
if (isset($_SERVER['HTTP_X_REQUESTED_WITH']) && $_SERVER['HTTP_X_REQUESTED_WITH'] === 'XMLHttpRequest') {
    ob_start();
    ?>
    <?php if ($page === 'home'): ?>
      <section class="hero">
        <div class="hero-text">
          <h1>Fresh and <span>Organic</span> Products for You</h1>
          <p>Healthy and delicious food for a fresh morning breakfast. Eat daily for good health and mind. Order now and get 20% off on your first order!</p>
          <button class="btn" onclick="navigateTo('products')">View Products</button>
          <button class="btn" onclick="navigateTo('products')">Order Now</button>
          <button class="btn" onclick="navigateTo('orders')">View Orders</button>
        </div>
        <img src="2.jpg" alt="Grocery basket with vegetables">
      </section>

      <section class="features" id="features">
        <div class="feature-box">
          <img src="https://cdn-icons-png.flaticon.com/512/2331/2331970.png" alt="Fast Delivery Icon">
          <h3>Fast Delivery</h3>
          <p>Enjoy swift delivery to your doorstep within 24 hours, handled by our professional riders. Free delivery on orders over $50!</p>
          <button class="btn" onclick="readMore('Fast Delivery')">Read More</button>
        </div>
        <div class="feature-box">
          <img src="https://cdn-icons-png.flaticon.com/512/10371/10371807.png" alt="Mobile Money Payment Icon">
          <h3>Easy Payments</h3>
          <p>Choose from Mobile Money, Card, or Cash on Delivery for secure and seamless transactions.</p>
          <button class="btn" onclick="readMore('Easy Payments')">Read More</button>
        </div>
        <div class="feature-box">
          <img src="https://cdn-icons-png.flaticon.com/512/942/942748.png" alt="Quality Assurance Icon">
          <h3>Quality Assurance</h3>
          <p>Strict quality control ensures freshness and satisfaction with every order.</p>
          <button class="btn" onclick="readMore('Quality Assurance')">Read More</button>
        </div>
        <div id="product-list" style="display: none; width: 100%; margin-top: 20px;"></div>
      </section>

    <?php elseif ($page === 'products'): ?>
      <section class="hero">
        <div class="hero-text">
          <h1>Our <span>Organic</span> Products</h1>
          <p>Browse our fresh and high-quality products, categorized for your convenience. Click any product to view all available items in the market.</p>
        </div>
      </section>
      <?php foreach ($categories as $category): ?>
        <?php if (!empty($products_by_category[$category])): ?>
          <section class="category-well" id="<?php echo strtolower(str_replace(' ', '-', $category)); ?>">
            <h2><?php echo htmlspecialchars($category); ?></h2>
            <div class="product-grid">
              <?php foreach ($products_by_category[$category] as $product): ?>
                <div class="product-card<?php echo $product['seasonal'] ? ' seasonal' : ''; ?>">
                  <img src="<?php echo htmlspecialchars($product['image']); ?>" alt="<?php echo htmlspecialchars($product['name']); ?>">
                  <h3><?php echo htmlspecialchars($product['name']); ?><?php echo $product['seasonal'] ? ' <span class="seasonal-tag">Seasonal</span>' : ''; ?></h3>
                  <p><?php echo htmlspecialchars($product['description'] ?? 'No description available'); ?></p>
                  <p class="price">Price: $<?php echo number_format($product['price'], 2); ?>/kg</p>
                  <p class="stock">Available: <?php echo $product['stock']; ?> units</p>
                  <form onsubmit="addToCart(event, <?php echo $product['id']; ?>)">
                    <input type="number" name="quantity" value="1" min="1" max="<?php echo $product['stock']; ?>" style="width: 60px; margin-bottom: 10px;">
                    <button type="submit" class="btn">Add to Cart</button>
                  </form>
                  <button class="btn" onclick="showProductModal(<?php echo $product['id']; ?>)">View All Products</button>
                </div>
              <?php endforeach; ?>
            </div>
          </section>
        <?php endif; ?>
      <?php endforeach; ?>

    <?php elseif ($page === 'cart'): ?>
      <section class="section">
        <h2>Your Cart</h2>
        <?php if (empty($_SESSION['cart'])): ?>
          <p>Your cart is empty. <a href="#" data-page="products">Browse products</a> to add items.</p>
        <?php else: ?>
          <div class="product-grid">
            <?php $total = 0; ?>
            <?php foreach ($_SESSION['cart'] as $product_id => $item): ?>
              <?php $subtotal = $item['price'] * $item['quantity']; $total += $subtotal; ?>
              <div class="product-card">
                <img src="<?php echo htmlspecialchars($item['image']); ?>" alt="<?php echo htmlspecialchars($item['name']); ?>">
                <h3><?php echo htmlspecialchars($item['name']); ?></h3>
                <p>Price: $<?php echo number_format($item['price'], 2); ?> | Quantity: <?php echo $item['quantity']; ?></p>
                <p>Subtotal: $<?php echo number_format($subtotal, 2); ?></p>
                <button class="btn" onclick="removeFromCart(<?php echo $product_id; ?>)">Remove</button>
              </div>
            <?php endforeach; ?>
          </div>
          <div style="text-align: right; margin-top: 20px;">
            <h3>Total: $<?php echo number_format($total, 2); ?></h3>
            <button class="btn" onclick="navigateTo('checkout')">Proceed to Checkout</button>
          </div>
        <?php endif; ?>
      </section>

    <?php elseif ($page === 'orders'): ?>
      <section class="section">
        <h2>Your Orders</h2>
        <div style="margin-bottom: 15px;">
          <label for="customer_email_orders">Enter Your Email:</label><br>
          <input type="email" id="customer_email_orders" name="customer_email" value="<?php echo isset($_SESSION['user_email']) ? htmlspecialchars($_SESSION['user_email']) : ''; ?>" required style="width: 100%; padding: 10px; border-radius: 5px; border: 1px solid #E0E0E0;">
          <button class="btn" onclick="viewOrders()">View Orders</button>
        </div>
        <div id="orders-list"></div>
      </section>

    <?php elseif ($page === 'checkout'): ?>
      <section class="section">
        <h2>Checkout</h2>
        <div id="checkout-message"></div>
        <form id="checkout-form" onsubmit="submitCheckout(event)">
          <div style="margin-bottom: 15px;">
            <label for="customer_name">Full Name:</label><br>
            <input type="text" id="customer_name" name="customer_name" value="<?php echo isset($_SESSION['user_name']) ? htmlspecialchars($_SESSION['user_name']) : ''; ?>" required style="width: 100%; padding: 10px; border-radius: 5px; border: 1px solid #E0E0E0;">
          </div>
          <div style="margin-bottom: 15px;">
            <label for="customer_email">Email:</label><br>
            <input type="email" id="customer_email" name="customer_email" value="<?php echo isset($_SESSION['user_email']) ? htmlspecialchars($_SESSION['user_email']) : ''; ?>" required style="width: 100%; padding: 10px; border-radius: 5px; border: 1px solid #E0E0E0;">
          </div>
          <div style="margin-bottom: 15px;">
            <label for="payment_method">Payment Method:</label><br>
            <select id="payment_method" name="payment_method" required style="width: 100%; padding: 10px; border-radius: 5px; border: 1px solid #E0E0E0;">
              <option value="" disabled selected>Select Payment Method</option>
              <option value="Mobile Money">Mobile Money</option>
              <option value="Card">Card</option>
              <option value="Cash on Delivery">Cash on Delivery</option>
            </select>
          </div>
          <button type="submit" class="btn">Place Order</button>
        </form>
      </section>
    <?php endif; ?>
    <?php
    $content = ob_get_clean();
    if (isset($_SERVER['HTTP_X_REQUESTED_WITH'])) {
        echo $content;
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>Grocery Organic Shop</title>
  <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;600&display=swap" rel="stylesheet">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css" integrity="sha512-iecdLmaskl7CVkqkXNQ/ZH/XLlvWZOJyj7Yy7tcenmpD1ypASozpmT/E0iPtmFIB46ZmdtAc9eNBvH0H/ZpiBw==" crossorigin="anonymous" referrerpolicy="no-referrer" />
  <style>
    * {
      margin: 0;
      padding: 0;
      box-sizing: border-box;
      font-family: 'Poppins', sans-serif;
    }

    html {
      scroll-behavior: smooth;
    }

    body {
      background-color: #2E2E2E;
      color: #E0E0E0;
      display: flex;
      flex-direction: column;
      min-height: 100vh;
    }

    header {
      background-color: #1C2526;
      padding: 20px 50px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      box-shadow: 0 2px 4px rgba(0,0,0,0.3);
      flex-wrap: wrap;
      position: sticky;
      top: 0;
      z-index: 1000;
      transition: background-color 0.3s ease, box-shadow 0.3s ease;
    }

    header.scrolled {
      background-color: rgba(28, 37, 38, 0.95);
      box-shadow: 0 4px 8px rgba(0,0,0,0.5);
    }

    .logo {
      font-size: 24px;
      font-weight: bold;
      color: #FFFFFF;
      display: flex;
      align-items: center;
    }

    .logo img {
      height: 50px;
      margin-right: 10px;
    }

    nav {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
    }

    nav a, nav span, nav button {
      margin: 0 10px;
      text-decoration: none;
      color: #E0E0E0;
      font-size: 16px;
      transition: color 0.3s ease;
      background: none;
      border: none;
      cursor: pointer;
    }

    nav a:hover, nav button:not(.auth-btn):hover {
      color: #B0B0B0;
    }

    nav .auth-btn {
      padding: 8px 16px;
      background-color: #1C2526;
      color: #FFFFFF;
      border-radius: 20px;
      font-size: 14px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 1px;
      transition: all 0.3s ease;
    }

    nav .auth-btn:hover {
      background-color: #4A4A4A;
      transform: scale(1.05);
      box-shadow: 0 4px 8px rgba(0,0,0,0.3);
    }

    .modal {
      display: none;
      position: fixed;
      top: 0;
      left: 0;
      width: 100%;
      height: 100%;
      background-color: rgba(0,0,0,0.7);
      z-index: 2000;
      justify-content: center;
      align-items: center;
    }

    .modal-content {
      background: linear-gradient(135deg, #2E2E2E, #1C2526);
      padding: 30px;
      border-radius: 15px;
      width: 100%;
      max-width: 500px;
      position: relative;
      max-height: 80vh;
      overflow-y: auto;
      box-shadow: 0 8px 16px rgba(0,0,0,0.5);
    }

    .modal-content .close {
      position: absolute;
      right: 15px;
      top: 15px;
      font-size: 24px;
      color: #E0E0E0;
      cursor: pointer;
      transition: color 0.3s ease;
    }

    .modal-content .close:hover {
      color: #B0B0B0;
    }

    .modal-content h2 {
      font-size: 24px;
      color: #FFFFFF;
      text-align: center;
      margin-bottom: 20px;
    }

    .modal-content form {
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    .modal-content input, .modal-content select {
      padding: 12px;
      border-radius: 8px;
      border: 1px solid #E0E0E0;
      font-size: 16px;
      background-color: #3A3A3A;
      color: #FFFFFF;
      transition: all 0.3s ease;
    }

    .modal-content input:focus, .modal-content select:focus {
      outline: none;
      border-color: #B0B0B0;
      box-shadow: 0 0 5px rgba(176, 176, 176, 0.3);
      transform: scale(1.02);
    }

    .modal-content input::placeholder {
      color: #B0B0B0;
      opacity: 0.8;
    }

    .modal-content button {
      padding: 12px;
      background: linear-gradient(135deg, #1C2526, #4A4A4A);
      color: #FFFFFF;
      border: none;
      border-radius: 8px;
      cursor: pointer;
      font-size: 16px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 1px;
      transition: all 0.3s ease;
    }

    .modal-content button:hover {
      background: linear-gradient(135deg, #4A4A4A, #1C2526);
      transform: scale(1.05);
      box-shadow: 0 4px 8px rgba(0,0,0,0.3);
    }

    .modal-content .toggle-form {
      text-align: center;
      color: #B0B0B0;
      cursor: pointer;
      font-size: 14px;
      transition: all 0.3s ease;
    }

    .modal-content .toggle-form:hover {
      text-decoration: underline;
      color: #FFFFFF;
    }

    .modal-message {
      margin-bottom: 15px;
      text-align: center;
      font-size: 14px;
    }

    .modal-message.success {
      color: #B0B0B0;
    }

    .modal-message.error {
      color: #D32F2F;
    }

    .password-toggle {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .password-toggle input[type="checkbox"] {
      width: auto;
      appearance: none;
      width: 20px;
      height: 20px;
      border: 2px solid #B0B0B0;
      border-radius: 4px;
      cursor: pointer;
      position: relative;
    }

    .password-toggle input[type="checkbox"]:checked::after {
      content: '\f00c';
      font-family: 'Font Awesome 6 Free';
      font-weight: 900;
      color: #B0B0B0;
      position: absolute;
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%);
      font-size: 12px;
    }

    .password-toggle label {
      font-size: 14px;
      color: #E0E0E0;
    }

    .product-modal-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 15px;
      margin-top: 20px;
    }

    .product-modal-card {
      background-color: #3A3A3A;
      padding: 15px;
      border-radius: 5px;
      text-align: center;
    }

    .product-modal-card img {
      max-width: 100%;
      max-height: 100px;
      object-fit: cover;
      border-radius: 5px;
      margin-bottom: 10px;
    }

    .hero {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 40px 20px;
      background-color: #1C2526;
      flex-wrap: wrap;
      box-shadow: 0 2px 10px rgba(0,0,0,0.3);
      margin: 20px;
      border-radius: 10px;
    }

    .hero-text {
      flex: 1;
      min-width: 300px;
      margin-right: 20px;
    }

    .hero-text h1 {
      font-size: 32px;
      margin-bottom: 15px;
      color: #FFFFFF;
    }

    .hero-text h1 span {
      color: #B0B0B0;
    }

    .hero-text p {
      margin: 20px 0;
      color: #E0E0E0;
      line-height: 1.6;
    }

    .hero-text .btn {
      padding: 10px 20px;
      background-color: #1C2526;
      color: #FFFFFF;
      border: none;
      border-radius: 20px;
      cursor: pointer;
      font-size: 14px;
      margin-right: 10px;
      margin-bottom: 10px;
      transition: all 0.3s ease;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 1px;
    }

    .hero-text .btn:hover {
      background-color: #4A4A4A;
      transform: scale(1.05);
      box-shadow: 0 4px 8px rgba(0,0,0,0.3);
    }

    .hero img {
      flex: 1;
      max-width: 100%;
      height: auto;
      border-radius: 10px;
      margin-top: 20px;
    }

    .features {
      display: flex;
      justify-content: space-around;
      flex-wrap: wrap;
      padding: 40px 20px;
      background-color: #2E2E2E;
    }

    .feature-box {
      background-color: #1C2526;
      padding: 20px;
      border-radius: 10px;
      text-align: center;
      width: 100%;
      max-width: 300px;
      margin: 10px;
      box-shadow: 0 2px 10px rgba(0,0,0,0.3);
    }

    .feature-box img {
      width: 100%;
      height: auto;
      max-height: 100px;
      object-fit: contain;
      margin-bottom: 15px;
    }

    .feature-box h3 {
      margin-bottom: 10px;
      color: #FFFFFF;
    }

    .feature-box p {
      color: #E0E0E0;
      line-height: 1.6;
    }

    .feature-box .btn {
      margin-top: 15px;
      background-color: #1C2526;
      color: #FFFFFF;
      padding: 10px 20px;
      border: none;
      border-radius: 20px;
      cursor: pointer;
      font-size: 14px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 1px;
      transition: all 0.3s ease;
    }

    .feature-box .btn:hover {
      background-color: #4A4A4A;
      transform: scale(1.05);
      box-shadow: 0 4px 8px rgba(0,0,0,0.3);
    }

    .section {
      padding: 40px 20px;
      background-color: #1C2526;
      margin: 20px;
      border-radius: 10px;
      box-shadow: 0 2px 10px rgba(0,0,0,0.3);
    }

    .section h2 {
      font-size: 28px;
      margin-bottom: 20px;
      color: #FFFFFF;
      text-align: center;
    }

    .category-well {
      background-color: #1C2526;
      border: 1px solid #4A4A4A;
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 20px;
      box-shadow: 0 4px 8px rgba(0, 0, 0, 0.3);
      transition: transform 0.3s ease;
    }

    .category-well:hover {
      transform: translateY(-5px);
    }

    .category-well h2 {
      font-size: 24px;
      color: #FFFFFF;
      margin-bottom: 15px;
      text-align: left;
    }

    .product-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 20px;
    }

    .product-card {
      background-color: #3A3A3A;
      padding: 20px;
      border-radius: 10px;
      text-align: center;
      transition: transform 0.3s ease;
    }

    .product-card.seasonal {
      border: 2px solid #B0B0B0;
      background-color: #4A4A4A;
    }

    .product-card:hover {
      transform: scale(1.03);
      box-shadow: 0 4px 12px rgba(0,0,0,0.4);
    }

    .product-card img {
      width: 100%;
      max-height: 150px;
      object-fit: cover;
      border-radius: 5px;
      margin-bottom: 15px;
    }

    .product-card h3 {
      font-size: 20px;
      margin-bottom: 10px;
      color: #FFFFFF;
    }

    .product-card .seasonal-tag {
      background-color: #B0B0B0;
      color: #1C2526;
      padding: 2px 8px;
      border-radius: 12px;
      font-size: 12px;
      margin-left: 8px;
      vertical-align: middle;
    }

    .product-card p {
      color: #E0E0E0;
      margin-bottom: 15px;
    }

    .product-card .price {
      font-weight: 600;
      color: #B0B0B0;
    }

    .product-card .stock {
      font-size: 14px;
      color: #E0E0E0;
    }

    .btn {
      padding: 10px 20px;
      background-color: #1C2526;
      color: #FFFFFF;
      border: none;
      border-radius: 20px;
      cursor: pointer;
      font-size: 14px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 1px;
      transition: all 0.3s ease;
      margin: 5px;
    }

    .btn:hover {
      background-color: #4A4A4A;
      transform: scale(1.05);
      box-shadow: 0 4px 8px rgba(0,0,0,0.3);
    }

    .product-list {
      width: 100%;
      margin-top: 20px;
      padding: 20px;
      background-color: #1C2526;
      border-radius: 10px;
      box-shadow: 0 2px 10px rgba(0,0,0,0.3);
    }

    .product-list h3 {
      font-size: 24px;
      color: #FFFFFF;
      margin-bottom: 15px;
      text-align: center;
    }

    .fade-in {
      animation: fadeIn 0.5s ease-in;
    }

    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(10px); }
      to { opacity: 1; transform: translateY(0); }
    }

    footer {
      background-color: #1C2526;
      padding: 20px 50px;
      text-align: center;
      box-shadow: 0 -2px 4px rgba(0,0,0,0.3);
      margin-top: auto;
    }

    footer p {
      color: #E0E0E0;
      margin-bottom: 10px;
    }

    .social-links {
      display: flex;
      justify-content: center;
      gap: 20px;
      margin-bottom: 10px;
    }

    .social-links a {
      color: #E0E0E0;
      font-size: 24px;
      transition: color 0.3s ease;
    }

    .social-links a:hover {
      color: #B0B0B0;
    }

    footer .whatsapp {
      color: #B0B0B0;
      text-decoration: none;
      font-weight: 600;
    }

    footer .whatsapp:hover {
      color: #FFFFFF;
    }

    @media (max-width: 768px) {
      header {
        flex-direction: column;
        align-items: flex-start;
      }

      nav {
        margin-top: 10px;
        display: flex;
        flex-direction: column;
        gap: 10px;
        width: 100%;
        align-items: flex-start;
      }

      nav .auth-btn {
        width: 100%;
        text-align: center;
      }

      .section, .category-well {
        margin: 10px;
      }

      .hero {
        flex-direction: column;
        margin: 10px;
      }

      .hero-text .btn {
        display: inline-block;
        margin-bottom: 10px;
      }

      .modal-content {
        padding: 20px;
        max-width: 90%;
      }

      .product-list {
        padding: 15px;
      }

      footer {
        padding: 20px;
      }

      .social-links {
        flex-wrap: wrap;
        gap: 15px;
      }
    }
  </style>
</head>
<body>
  <header id="main-header">
    <div class="logo">
      <img src="https://cdn-icons-png.flaticon.com/512/2909/2909767.png" alt="Fruit Basket Icon">
      FRUITS STORE
    </div>
    <nav>
      <a href="#home" data-page="home">Home</a>
      <a href="#features" data-page="home">Features</a>
      <a href="#products" data-page="products">Products</a>
      <a href="#cart" data-page="cart">Cart (<span id="cart-count"><?php echo isset($_SESSION['cart']) ? count($_SESSION['cart']) : 0; ?></span>)</a>
      <?php if (isset($_SESSION['user_id'])): ?>
        <span>Welcome, <?php echo htmlspecialchars($_SESSION['user_name']); ?></span>
        <button onclick="logout()">Logout</button>
      <?php else: ?>
        <button class="auth-btn" onclick="showModal('login')">Login</button>
        <button class="auth-btn" onclick="showModal('register')">Register</button>
      <?php endif; ?>
    </nav>
  </header>

  <div id="auth-modal" class="modal">
    <div class="modal-content">
      <span class="close" onclick="closeModal()">&times;</span>
      <div id="login-form">
        <h2>Login</h2>
        <div id="login-message" class="modal-message"></div>
        <form onsubmit="submitLogin(event)">
          <input type="email" name="email" placeholder="Enter your email" required>
          <div class="password-toggle">
            <input type="password" name="password" id="login-password" placeholder="Enter your password" required>
            <input type="checkbox" id="show-login-password" onclick="togglePassword('login-password')">
            <label for="show-login-password">Show Password</label>
          </div>
          <button type="submit">Login</button>
          <p class="toggle-form" onclick="toggleForm('register')">Don't have an account? Register</p>
        </form>
      </div>
      <div id="register-form" style="display: none;">
        <h2>Register</h2>
        <div id="register-message" class="modal-message"></div>
        <form onsubmit="submitRegister(event)">
          <input type="text" name="name" placeholder="Enter your full name" required>
          <input type="email" name="email" placeholder="Enter your email" required>
          <div class="password-toggle">
            <input type="password" name="password" id="register-password" placeholder="Create a password" required>
            <input type="checkbox" id="show-register-password" onclick="togglePassword('register-password')">
            <label for="show-register-password">Show Password</label>
          </div>
          <button type="submit">Register</button>
          <p class="toggle-form" onclick="toggleForm('login')">Already have an account? Login</p>
        </form>
      </div>
    </div>
  </div>

  <div id="product-modal" class="modal">
    <div class="modal-content">
      <span class="close" onclick="closeProductModal()">&times;</span>
      <h2>Available Products</h2>
      <div id="product-modal-content" class="product-modal-grid"></div>
    </div>
  </div>

  <main id="content">
    <?php echo $content; ?>
  </main>

  <footer id="footer">
    <div class="social-links">
      <a href="https://wa.me/+250798452955" target="_blank" title="WhatsApp"><i class="fab fa-whatsapp"></i></a>
      <a href="https://www.instagram.com/yourprofile" target="_blank" title="Instagram"><i class="fab fa-instagram"></i></a>
      <a href="https://www.twitter.com/yourprofile" target="_blank" title="Twitter"><i class="fab fa-twitter"></i></a>
      <a href="https://www.facebook.com/yourprofile" target="_blank" title="Facebook"><i class="fab fa-facebook"></i></a>
    </div>
    <p>Contact us on WhatsApp: <a href="https://wa.me/+250798452955" class="whatsapp">+250 798452955</a></p>
    <p>&copy; 2025 Fruits Store. All rights reserved.</p>
  </footer>

  <script>
    let lastScrollTop = 0;
    window.addEventListener('scroll', () => {
      const header = document.getElementById('main-header');
      const currentScrollTop = window.pageYOffset || document.documentElement.scrollTop;

      if (currentScrollTop > lastScrollTop && currentScrollTop > 50) {
        header.classList.add('scrolled');
      } else if (currentScrollTop <= 50) {
        header.classList.remove('scrolled');
      }
      lastScrollTop = currentScrollTop <= 0 ? 0 : currentScrollTop;
    });

    function navigateTo(page, sectionId = null) {
      console.log('Navigating to:', page, sectionId);
      history.pushState({ page }, '', `?page=${page}`);
      fetchContent(page, sectionId);
    }

    function fetchContent(page, sectionId = null) {
      console.log('Fetching content for page:', page);
      fetch(`index.php?page=${page}`, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
        .then(response => {
          if (!response.ok) throw new Error('Network response was not ok');
          return response.text();
        })
        .then(data => {
          document.getElementById('content').innerHTML = data;
          if (page === 'checkout') {
            document.getElementById('checkout-message').innerHTML = '';
          } else if (page === 'orders') {
            document.getElementById('orders-list').innerHTML = '';
          } else if (page === 'home') {
            document.getElementById('product-list').style.display = 'none';
          }
          if (sectionId) {
            setTimeout(() => {
              const section = document.getElementById(sectionId);
              if (section) {
                section.scrollIntoView({ behavior: 'smooth' });
              }
            }, 100);
          }
        })
        .catch(error => {
          console.error('Error fetching content:', error);
          document.getElementById('content').innerHTML = '<p style="color: #D32F2F;">Error loading page</p>';
        });
    }

    function addToCart(event, productId) {
      event.preventDefault();
      event.stopPropagation();
      console.log('Adding to cart, product ID:', productId);
      const form = event.target;
      const quantity = form.querySelector('input[name="quantity"]').value;
      const data = new FormData();
      data.append('action', 'add_to_cart');
      data.append('product_id', productId);
      data.append('quantity', quantity);

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => response.json())
        .then(result => {
          console.log('Add to cart response:', result);
          if (result.success) {
            document.getElementById('cart-count').textContent = result.cart_count;
            alert('Product added to cart!');
            if (window.location.search.includes('page=products')) {
              fetchContent('products');
            }
            closeProductModal();
          } else {
            alert(result.message);
          }
        })
        .catch(error => {
          console.error('Error adding to cart:', error);
          alert('An error occurred while adding to cart');
        });
    }

    function removeFromCart(productId) {
      console.log('Removing from cart, product ID:', productId);
      const data = new FormData();
      data.append('action', 'remove_from_cart');
      data.append('product_id', productId);

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => response.json())
        .then(result => {
          console.log('Remove from cart response:', result);
          if (result.success) {
            document.getElementById('cart-count').textContent = result.cart_count;
            fetchContent('cart');
          }
        })
        .catch(error => {
          console.error('Error removing from cart:', error);
          alert('An error occurred while removing from cart');
        });
    }

    function submitCheckout(event) {
      event.preventDefault();
      console.log('Submitting checkout');
      const form = event.target;
      const data = new FormData(form);
      data.append('action', 'checkout');

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => response.json())
        .then(result => {
          console.log('Checkout response:', result);
          const messageDiv = document.getElementById('checkout-message');
          if (result.success) {
            messageDiv.innerHTML = `<p style="color: #B0B0B0;">${result.message}</p><a href="#" class="btn" data-page="products">Continue Shopping</a>`;
            document.getElementById('cart-count').textContent = '0';
            form.reset();
            fetchContent('products');
          } else {
            messageDiv.innerHTML = `<p style="color: #D32F2F;">${result.message}</p>`;
          }
        })
        .catch(error => {
          console.error('Error during checkout:', error);
          document.getElementById('checkout-message').innerHTML = '<p style="color: #D32F2F;">An error occurred during checkout</p>';
        });
    }

    function viewOrders() {
      console.log('Viewing orders');
      const email = document.getElementById('customer_email_orders').value;
      const data = new FormData();
      data.append('action', 'view_orders');
      data.append('customer_email', email);

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => response.json())
        .then(result => {
          console.log('View orders response:', result);
          const ordersList = document.getElementById('orders-list');
          if (result.success) {
            if (result.orders.length === 0) {
              ordersList.innerHTML = '<p>No orders found for this email.</p>';
            } else {
              let html = '<div class="product-grid">';
              result.orders.forEach(order => {
                html += `
                  <div class="product-card">
                    <h3>Order #${order.id}</h3>
                    <p>Items: ${order.items}</p>
                    <p>Total: $${parseFloat(order.total).toFixed(2)}</p>
                    <p>Payment Method: ${order.payment_method}</p>
                    <p>Date: ${new Date(order.order_date).toLocaleString()}</p>
                  </div>
                `;
              });
              html += '</div>';
              ordersList.innerHTML = html;
            }
          } else {
            ordersList.innerHTML = `<p style="color: #D32F2F;">${result.message}</p>`;
          }
        })
        .catch(error => {
          console.error('Error fetching orders:', error);
          document.getElementById('orders-list').innerHTML = '<p style="color: #D32F2F;">An error occurred while fetching orders</p>';
        });
    }

    function showModal(formType) {
      console.log('Showing modal:', formType);
      document.getElementById('auth-modal').style.display = 'flex';
      toggleForm(formType);
      document.getElementById('login-message').innerHTML = '';
      document.getElementById('register-message').innerHTML = '';
    }

    function closeModal() {
      console.log('Closing modal');
      document.getElementById('auth-modal').style.display = 'none';
      document.getElementById('login-form').style.display = 'block';
      document.getElementById('register-form').style.display = 'none';
      document.getElementById('login-message').innerHTML = '';
      document.getElementById('register-message').innerHTML = '';
    }

    function toggleForm(formType) {
      console.log('Toggling form to:', formType);
      document.getElementById('login-form').style.display = formType === 'login' ? 'block' : 'none';
      document.getElementById('register-form').style.display = formType === 'register' ? 'block' : 'none';
      document.getElementById('login-message').innerHTML = '';
      document.getElementById('register-message').innerHTML = '';
    }

    function submitLogin(event) {
      event.preventDefault();
      console.log('Submitting login');
      const form = event.target;
      const data = new FormData(form);
      data.append('action', 'login');
      const messageDiv = document.getElementById('login-message');

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => {
          console.log('Login response status:', response.status);
          if (!response.ok) throw new Error('Network response was not ok');
          return response.json();
        })
        .then(result => {
          console.log('Login response:', result);
          if (result.success) {
            messageDiv.innerHTML = `<p class="modal-message success">${result.message}</p>`;
            setTimeout(() => {
              closeModal();
              window.location.reload();
            }, 1000);
          } else {
            messageDiv.innerHTML = `<p class="modal-message error">${result.message}</p>`;
          }
        })
        .catch(error => {
          console.error('Error during login:', error);
          messageDiv.innerHTML = '<p class="modal-message error">An error occurred during login</p>';
        });
    }

    function submitRegister(event) {
      event.preventDefault();
      console.log('Submitting register');
      const form = event.target;
      const password = form.querySelector('input[name="password"]').value;
      if (password.length < 6) {
        document.getElementById('register-message').innerHTML = '<p class="modal-message error">Password must be at least 6 characters</p>';
        return;
      }
      const data = new FormData(form);
      data.append('action', 'register');
      const messageDiv = document.getElementById('register-message');

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => {
          console.log('Register response status:', response.status);
          if (!response.ok) throw new Error('Network response was not ok');
          return response.json();
        })
        .then(result => {
          console.log('Register response:', result);
          if (result.success) {
            messageDiv.innerHTML = `<p class="modal-message success">${result.message}</p>`;
            setTimeout(() => {
              closeModal();
              window.location.reload();
            }, 1000);
          } else {
            messageDiv.innerHTML = `<p class="modal-message error">${result.message}</p>`;
          }
        })
        .catch(error => {
          console.error('Error during registration:', error);
          messageDiv.innerHTML = '<p class="modal-message error">An error occurred during registration</p>';
        });
    }

    function logout() {
      console.log('Logging out');
      const data = new FormData();
      data.append('action', 'logout');

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => response.json())
        .then(result => {
          console.log('Logout response:', result);
          if (result.success) {
            window.location.reload();
          }
        })
        .catch(error => {
          console.error('Error during logout:', error);
          alert('An error occurred during logout');
        });
    }

    function showProductModal(productId) {
      console.log('Showing product modal for ID:', productId);
      const data = new FormData();
      data.append('action', 'get_products');

      fetch('index.php', {
        method: 'POST',
        body: data
      })
        .then(response => response.json())
        .then(result => {
          console.log('Product modal response:', result);
          if (result.success) {
            const modalContent = document.getElementById('product-modal-content');
            let html = '';
            const categories = [
              'Fruits',
              'Vegetables',
              'Dairy',
              'Grains',
              'Pantry Staples',
              'Beverages',
              'Snacks & Sweets',
              'Frozen & Perishable Goods',
              'Organic & Specialty Products',
              'Household & Miscellaneous'
            ];
            categories.forEach(category => {
              const categoryProducts = result.products.filter(p => p.category === category);
              if (categoryProducts.length > 0) {
                html += `
                  <div class="category-well">
                    <h3>${category}</h3>
                    <div class="product-modal-grid">
                `;
                categoryProducts.forEach(product => {
                  html += `
                    <div class="product-modal-card${product.seasonal ? ' seasonal' : ''}">
                      <img src="${product.image}" alt="${product.name}">
                      <h4>${product.name}${product.seasonal ? ' <span class="seasonal-tag">Seasonal</span>' : ''}</h4>
                      <p>${product.description || 'No description available'}</p>
                      <p>Price: $${parseFloat(product.price).toFixed(2)}/kg</p>
                      <p>Available: ${product.stock} units</p>
                      <form onsubmit="addToCart(event, ${product.id})">
                        <input type="number" name="quantity" value="1" min="1" max="${product.stock}" style="width: 60px; margin-bottom: 10px;">
                        <button type="submit" class="btn">Add to Cart</button>
                      </form>
                    </div>
                  `;
                });
                html += `</div></div>`;
              }
            });
            modalContent.innerHTML = html;
            document.getElementById('product-modal').style.display = 'flex';
          } else {
            alert('Failed to load products');
          }
        })
        .catch(error => {
          console.error('Error loading products:', error);
          alert('An error occurred while loading products');
        });
    }

    function closeProductModal() {
      console.log('Closing product modal');
      document.getElementById('product-modal').style.display = 'none';
    }

    function togglePassword(inputId) {
      console.log('Toggling password visibility for:', inputId);
      const input = document.getElementById(inputId);
      input.type = input.type === 'password' ? 'text' : 'password';
    }

    function toggleProductList() {
      console.log('Toggling product list');
      const productList = document.getElementById('product-list');
      if (productList.style.display === 'none' || productList.innerHTML === '') {
        const data = new FormData();
        data.append('action', 'get_products');
        fetch('index.php', {
          method: 'POST',
          body: data
        })
          .then(response => response.json())
          .then(result => {
            console.log('Product list response:', result);
            if (result.success) {
              let html = '<div class="product-list">';
              const categories = [
                'Fruits',
                'Vegetables',
                'Dairy',
                'Grains',
                'Pantry Staples',
                'Beverages',
                'Snacks & Sweets',
                'Frozen & Perishable Goods',
                'Organic & Specialty Products',
                'Household & Miscellaneous'
              ];
              categories.forEach(category => {
                const categoryProducts = result.products.filter(p => p.category === category);
                if (categoryProducts.length > 0) {
                  html += `
                    <div class="category-well">
                      <h3>${category}</h3>
                      <div class="product-grid">
                  `;
                  categoryProducts.forEach(product => {
                    html += `
                      <div class="product-card${product.seasonal ? ' seasonal' : ''}">
                        <img src="${product.image}" alt="${product.name}">
                        <h3>${product.name}${product.seasonal ? ' <span class="seasonal-tag">Seasonal</span>' : ''}</h3>
                        <p>${product.description || 'No description available'}</p>
                        <p class="price">Price: $${parseFloat(product.price).toFixed(2)}/kg</p>
                        <p class="stock">Available: ${product.stock} units</p>
                        <form onsubmit="addToCart(event, ${product.id})">
                          <input type="number" name="quantity" value="1" min="1" max="${product.stock}" style="width: 60px; margin-bottom: 10px;">
                          <button type="submit" class="btn">Add to Cart</button>
                        </form>
                      </div>
                    `;
                  });
                  html += `</div></div>`;
                }
              });
              html += '</div>';
              productList.innerHTML = html;
              productList.style.display = 'block';
              productList.classList.add('fade-in');
              setTimeout(() => productList.classList.remove('fade-in'), 500);
            } else {
              alert('Failed to load products');
            }
          })
          .catch(error => {
            console.error('Error loading product list:', error);
            alert('An error occurred while loading products');
          });
      } else {
        productList.style.display = 'none';
        productList.innerHTML = '';
      }
    }

    function readMore(feature) {
      console.log('Read more clicked:', feature);
      toggleProductList();
    }

    document.querySelectorAll('nav a[data-page]').forEach(link => {
      link.addEventListener('click', event => {
        event.preventDefault();
        const page = event.target.getAttribute('data-page');
        const sectionId = event.target.getAttribute('href').substring(1);
        navigateTo(page, sectionId);
      });
    });

    window.addEventListener('popstate', event => {
      const page = event.state ? event.state.page : 'home';
      console.log('Popstate event, loading page:', page);
      fetchContent(page);
    });

    document.addEventListener('DOMContentLoaded', () => {
      const page = new URLSearchParams(window.location.search).get('page') || 'home';
      console.log('Page loaded:', page);
      fetchContent(page);
    });
  </script>
</body>
</html>